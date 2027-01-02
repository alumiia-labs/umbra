//! The report queue of one directory authority (Part 10 §10.4.2): the
//! authority holds a queue at a queue relay, as a client holds one, and
//! each link-fault report of a client arrives there sealed to its key.
//!
//! ```text
//! umbra-authority <settings file>
//! ```
//!
//! The settings file holds one `key=value` pair on each line. A deployment
//! names two directories, and the file holds no secret:
//!
//! ```text
//! keys=/etc/umbra-signer/keys             # the key directory of the signer
//! secrets=/var/lib/umbra-authority/secrets
//! index=0                                 # this authority in the key set
//! verdicts=/var/lib/umbra-authority/verdicts
//! manifest=/var/www/umbra/.well-known/umbra/manifest
//! keyset=/var/www/umbra/.well-known/umbra/keyset.bin
//! state=/var/lib/umbra-authority/report-queue.state
//! queue=/var/lib/umbra-authority/report-queue.bin
//! aggregators=0,1                         # the aggregators of §10.8 that it plays
//! ```
//!
//! `keys` is the directory that `umbra-signer keygen` made. The key of the
//! authority `index` is the file `authority-<index>.seed` there, and the
//! key of an aggregator is the file of its index. `secrets` holds the two
//! secrets of the report queue: `queue-client.seed`, the identity of the
//! queue client, and `report.seed`, the X25519 key of the reports. The
//! program makes each one at its first start, readable by its owner alone.
//! On a Unix system it refuses a key file or a secret file that a group or
//! each other user can read.
//!
//! A test network gives the seeds in the settings file in the place of the
//! two directories, and it names the root that its relays chain to:
//!
//! ```text
//! seed=<64 hex characters>                # the seed of the test authorities
//! root_seed=<64 hex characters>           # the identity of the queue client
//! report_seed=<64 hex characters>         # the X25519 key of the reports
//! ca=tests/fixtures/tls/ca.pem            # the root that the relays chain to
//! host_alias=10.0.2.2                     # dial 127.0.0.1 in place of it
//! ```
//!
//! A settings file with those seeds protects nothing. A file that holds a
//! `keys` line and a `seed` line does not parse.
//!
//! The program writes `queue` once the relay made the queue, and the
//! signer signs that file into the next manifest (`REL-167`). The standard
//! output gives the totals of the reports, one line each minute at most,
//! and no hop of a report. The file `state` holds the keys of the queue,
//! readable by its owner alone.
//!
//! After the end of each epoch the authority reads the noised chain count
//! of each relay that `FAULT_MIN_REPORTS` reports of that epoch name, from
//! the two aggregators of §10.8. A relay whose fault rate reaches
//! `RELAY_FAULT_RATE` gets an isolation query on the chain of the last of
//! its reports (`REL-080`, `REL-112`, `REL-195`). A query on the evidence of
//! the authority (`REL-108`) runs as
//!
//! ```text
//! umbra-authority <settings file> probe <relay>,<relay>,<relay>
//! ```
//!
//! with the three `relay_id` values of a chain in hex, the ingress first. A
//! verdict is one line of the file `verdicts`. The noised chain count of one
//! relay in one ended epoch prints as
//!
//! ```text
//! umbra-authority <settings file> count <relay> <epoch>
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::arithmetic_side_effects))]

mod isolation;
mod stats;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
    time::{Duration, SystemTime},
};
use umbra_ffi::clock::unix_now;

use tokio::sync::mpsc;
use umbra_core::{
    abuse::pow::ChallengeBook,
    directory::{
        bloc::BlocList,
        manifest::{ListedRelay, RelayManifest, RelaySet},
        report::LinkFaultReport,
        root::{Consensus, DirectoryKeySet},
        EPOCH_SECONDS,
    },
    session::node::{ClientNode, ContactId, RelayInfo, StateChange},
};
use umbra_crypto::{
    handshake::nk::RelayStatic,
    hash::sha3_256,
    hex,
    hierarchy::RootIdentity,
    seal,
    secret::Secret,
    sign::{SigningKey, VerifyingKey},
};
use umbra_ffi::runtime::{run_client, Command, Persist, Update};
use umbra_transport::{native, Dial};

/// The wait before a run that ended starts again.
const RETRY: Duration = Duration::from_secs(5);
/// `FAULT_MIN_REPORTS`: the reports of one epoch below which no query runs
/// (`REL-112`).
const FAULT_MIN_REPORTS: u16 = 3;
/// `RELAY_FAULT_RATE`: the reports of one epoch over the chains of one
/// relay at which a query runs (`REL-080`).
const RELAY_FAULT_RATE: f64 = 0.02;
/// The wait after the end of an epoch before its shares are read: each
/// relay makes them at its first tick of the next epoch (`REL-190`).
const SHARE_SETTLE: u64 = 120;
/// The period of the check for an ended epoch.
const EVALUATE_EVERY: Duration = Duration::from_secs(60);
/// The first wait before the `NEW` of the report queue goes again
/// (`REL-208`).
const QUEUE_RETRY: Duration = Duration::from_secs(30);
/// The longest such wait. It is below one epoch, thus `REL-166` holds when
/// the relay has room again.
const QUEUE_RETRY_MAX: Duration = Duration::from_secs(15 * 60);

/// The wait before the next `NEW`. Each later wait is twice the wait
/// before it, up to `QUEUE_RETRY_MAX` (`REL-208`).
fn next_wait(wait: &mut Duration) -> Duration {
    let now = *wait;
    *wait = now.saturating_mul(2).min(QUEUE_RETRY_MAX);
    now
}

/// Where the keys of the authorities come from.
enum KeySource {
    /// The seed of the test authorities, in the settings file.
    TestSeed([u8; 32]),
    /// The key directory of the signer: one seed file for each authority,
    /// readable by its owner alone.
    Directory(PathBuf),
}

struct Settings {
    keys: KeySource,
    index: u8,
    verdicts: PathBuf,
    manifest: PathBuf,
    keyset: PathBuf,
    /// The root that the relays chain to, or none for the public roots.
    ca: Option<String>,
    root_seed: Secret<32>,
    report_seed: Secret<32>,
    state: PathBuf,
    queue: PathBuf,
    /// The aggregators of §10.8 that this program plays, by index.
    aggregators: Vec<u8>,
    /// An address that a relay lists for clients and that this machine
    /// reaches as `127.0.0.1`, as the `host_alias` of a relay.
    host_alias: Option<[u8; 4]>,
}

/// A secret of 32 bytes from hex. The bytes go into the secret with no
/// copy that stays.
fn secret32(text: &str) -> Option<Secret<32>> {
    let mut secret = Secret::<32>::zeroed();
    hex::read_into(text, secret.expose_mut())?;
    Some(secret)
}

/// Reads a secret of 32 bytes from its file in hex. On a Unix system a
/// file that a group or each other user can read gives none. The mode comes
/// from the open file, thus no party puts another file at the path between
/// the check and the read. A file of that mode that this process can read
/// belongs to its user or to root, thus no separate owner check runs.
fn read_secret(path: &std::path::Path) -> Option<Secret<32>> {
    let mut file = std::fs::File::open(path).ok()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata().ok()?.permissions().mode();
        if mode & 0o077 != 0 {
            eprintln!("{} is open to more than its owner", path.display());
            return None;
        }
    }

    let mut text = zeroize::Zeroizing::new(String::new());
    std::io::Read::read_to_string(&mut file, &mut text).ok()?;
    secret32(text.trim())
}

/// Reads the secret at `path`, or makes it from the generator of the
/// operating system, readable by its owner alone.
fn secret_at(path: &std::path::Path) -> Option<Secret<32>> {
    if path.exists() {
        return read_secret(path);
    }

    let mut secret = Secret::<32>::zeroed();
    umbra_crypto::rand_core::TryRng::try_fill_bytes(
        &mut umbra_ffi::runtime::OsRng,
        secret.expose_mut(),
    )
    .ok()?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let text = zeroize::Zeroizing::new(hex::write(secret.expose()));
    let mut file = options.open(path).ok()?;
    std::io::Write::write_all(&mut file, text.as_bytes()).ok()?;
    file.sync_all().ok()?;
    Some(secret)
}

fn read_settings(path: &str) -> Option<Settings> {
    let text = std::fs::read_to_string(path).ok()?;
    let values: BTreeMap<&str, &str> = text
        .lines()
        .filter_map(|line| line.split('#').next())
        .map(str::trim)
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim(), value.trim()))
        .collect();

    // A deployment names the key directory and the secret directory. A
    // test network gives each seed in the file.
    let (keys, root_seed, report_seed) = match (values.get("keys"), values.get("seed")) {
        (Some(dir), None) => {
            if values.contains_key("root_seed") || values.contains_key("report_seed") {
                eprintln!("a settings file with a keys line holds no seed");
                return None;
            }

            let secrets = PathBuf::from(values.get("secrets")?);
            std::fs::create_dir_all(&secrets).ok()?;
            (
                KeySource::Directory(PathBuf::from(dir)),
                secret_at(&secrets.join("queue-client.seed"))?,
                secret_at(&secrets.join("report.seed"))?,
            )
        }
        (None, Some(seed)) => (
            KeySource::TestSeed(hex::read_array::<32>(seed)?),
            secret32(values.get("root_seed")?)?,
            secret32(values.get("report_seed")?)?,
        ),
        _ => return None,
    };

    Some(Settings {
        keys,
        index: values.get("index")?.parse().ok()?,
        verdicts: values.get("verdicts")?.into(),
        manifest: values.get("manifest")?.into(),
        keyset: values.get("keyset")?.into(),
        ca: values.get("ca").map(|ca| (*ca).to_owned()),
        root_seed,
        report_seed,
        state: values.get("state")?.into(),
        queue: values.get("queue")?.into(),
        aggregators: values
            .get("aggregators")
            .map(|list| {
                list.split(',')
                    .filter_map(|index| index.trim().parse().ok())
                    .collect()
            })
            .unwrap_or_default(),
        host_alias: match values.get("host_alias") {
            Some(alias) => Some(alias.parse::<std::net::Ipv4Addr>().ok()?.octets()),
            None => None,
        },
    })
}

/// The store of the authority: the stored form of its report queue, which
/// the node gives as the state of a rendezvous queue.
struct QueueStore {
    state: PathBuf,
}

impl Persist for QueueStore {
    fn commit(&mut self, changes: Vec<StateChange>, _received: &[(ContactId, &[u8])]) -> bool {
        for change in changes {
            if let StateChange::RendezvousQueue { state, .. } = change {
                if write_private(&self.state, &state).is_err() {
                    return false;
                }
            }
        }
        true
    }
}

/// Writes `bytes` to `path`, readable by its owner alone. The bytes go to a
/// file beside it first, thus a crash leaves the old file or the new one.
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    write_whole(path, bytes, true)
}

/// Writes `bytes` to `path` through a file beside it. A private file is
/// readable by its owner alone. Each other file takes the mode of the
/// process, for a file that another program reads.
fn write_whole(path: &std::path::Path, bytes: &[u8], is_private: bool) -> std::io::Result<()> {
    let mut part = path.as_os_str().to_owned();
    part.push(".part");
    let part = PathBuf::from(part);

    // A part of an earlier crash can have another mode, and the mode below
    // applies to a new file alone.
    match std::fs::remove_file(&part) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if is_private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = is_private;

    let mut file = options.open(&part)?;
    std::io::Write::write_all(&mut file, bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&part, path)
}

/// The key of the authority `index`: from the seed of the test authorities
/// as `umbra-test-authority` derives it, or from its seed file in the key
/// directory of the signer.
fn authority_key(settings: &Settings, index: u8) -> Option<SigningKey> {
    let seed = match &settings.keys {
        KeySource::TestSeed(seed) => {
            Secret::new(sha3_256(&[b"umbra/test/authority", seed, &[index]]))
        }
        KeySource::Directory(dir) => read_secret(&dir.join(format!("authority-{index}.seed")))?,
    };
    Some(SigningKey::from_seed(seed))
}

/// The TLS configuration of each dial: the root of a test network, or the
/// public roots.
fn tls_of(settings: &Settings) -> Result<Arc<native::ClientConfig>, &'static str> {
    match &settings.ca {
        Some(ca) => native::tls_config_with_root_file(ca),
        None => native::tls_config(),
    }
    .map_err(|_| "the root does not read")
}

fn info(relay: &ListedRelay) -> RelayInfo {
    RelayInfo {
        candidate: relay.candidate,
        key: RelayStatic {
            s: relay.ntor_pk,
            relay_id: relay.candidate.relay_id,
        },
    }
}

fn dial_of(relay: &ListedRelay, host_alias: Option<[u8; 4]>) -> Dial {
    let addr_v4 = if host_alias == Some(relay.addr_v4) {
        [127, 0, 0, 1]
    } else {
        relay.addr_v4
    };
    Dial {
        host: relay.host.clone(),
        link_pin: relay.link_pin,
        addr_v4: Some(addr_v4),
        addr_v6: None,
        port: relay.port,
    }
}

/// The ingress relay of a verified set that `draw` selects, which the tool
/// dials. With one fixed relay, an outage of that relay would stop each read
/// of the report queue (`REL-166`).
fn guard_of(set: &RelaySet, draw: u64) -> Result<&ListedRelay, &'static str> {
    let ingress: Vec<&ListedRelay> = set
        .relays
        .iter()
        .filter(|relay| relay.candidate.ingress && relay.addr_v4 != [0; 4])
        .collect();

    draw.checked_rem(ingress.len() as u64)
        .and_then(|index| ingress.get(usize::try_from(index).ok()?).copied())
        .ok_or("the manifest holds no ingress relay")
}

/// A fresh draw for [`guard_of`].
fn fresh_draw() -> Result<u64, &'static str> {
    umbra_crypto::rand_core::TryRng::try_next_u64(&mut umbra_ffi::runtime::OsRng)
        .map_err(|_| "the system gives no randomness")
}

/// What one run reads from the manifest.
struct Network {
    /// The ingress relay to dial.
    guard: RelayInfo,
    dial: Dial,
    /// Each relay of a chain.
    chain: Vec<RelayInfo>,
    /// Each relay of the verified set, for the count of a report.
    listed: BTreeSet<[u8; 32]>,
    /// The verified set, with its removed links (`REL-184`).
    set: RelaySet,
}

/// The relays of the manifest that the key set verifies.
fn relays_of(settings: &Settings) -> Result<Network, &'static str> {
    let set = relay_set(settings)?;
    let guard = guard_of(&set, fresh_draw()?)?;
    let chain = set
        .relays
        .iter()
        .filter(|relay| !relay.candidate.ingress)
        .map(info)
        .collect();
    let listed = set
        .relays
        .iter()
        .map(|relay| relay.candidate.relay_id)
        .collect();
    Ok(Network {
        guard: info(guard),
        dial: dial_of(guard, settings.host_alias),
        chain,
        listed,
        set,
    })
}

/// The time of the last change of the manifest file.
fn manifest_time(settings: &Settings) -> Option<SystemTime> {
    std::fs::metadata(&settings.manifest)
        .and_then(|file| file.modified())
        .ok()
}

/// Whether the manifest file holds other relays or other removed links than
/// `held`. `read_at` is the time of the file that the last call read, thus a
/// file with no change costs no verification. A file that does not verify
/// changes nothing, and the next call reads it again.
fn has_new_set(settings: &Settings, held: &RelaySet, read_at: &mut Option<SystemTime>) -> bool {
    let modified = manifest_time(settings);
    if modified.is_none() || modified == *read_at {
        return false;
    }

    let Ok(set) = relay_set(settings) else {
        return false;
    };
    *read_at = modified;
    set.relays != held.relays || set.removed_links != held.removed_links
}

/// The challenges of the relays from the ingress relay, each under the
/// identity key of its relay (`ABU-068`). With them a `NEW` that a relay
/// under load refused pays with a proof of work (`ABU-014`, `ABU-048`).
async fn challenges(settings: &Settings) -> Option<ChallengeBook> {
    let set = relay_set(settings).ok()?;
    let guard = guard_of(&set, fresh_draw().ok()?).ok()?;
    let dial = dial_of(guard, settings.host_alias);
    let bundle = native::fetch_challenges(&dial, tls_of(settings).ok()?)
        .await
        .ok()?;

    let now = unix_now();
    let mut book = ChallengeBook::default();
    for challenge in ChallengeBook::parse_bundle(&bundle).ok()? {
        let identity = set
            .relays
            .iter()
            .find(|relay| relay.candidate.relay_id == challenge.verifier_id)
            .and_then(|relay| VerifyingKey::from_bytes(&relay.identity_pk).ok());
        if let Some(identity) = identity {
            let _ = book.take(challenge, &identity, now);
        }
    }
    Some(book)
}

/// The relay set of the manifest, verified under the key set. A manifest
/// with a part of the signed set gives none (`REL-147`). A probe of a chain
/// would find a listed relay absent, and the guard would come from a part.
fn relay_set(settings: &Settings) -> Result<RelaySet, &'static str> {
    let manifest = std::fs::read(&settings.manifest).map_err(|_| "the manifest does not read")?;
    let keyset = std::fs::read(&settings.keyset).map_err(|_| "the key set does not read")?;
    let (keyset, _) = DirectoryKeySet::parse(&keyset).map_err(|_| "the key set does not parse")?;
    let mut consensus = Consensus::new(keyset, 0).map_err(|_| "the key set does not parse")?;
    let manifest = RelayManifest::parse(&manifest).map_err(|_| "the manifest does not parse")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "the clock is before 1970")?
        .as_secs();
    let set = RelaySet::accept(&mut consensus, &manifest, &BlocList::v1(), now)
        .map_err(|_| "the manifest does not verify")?;
    if !set.is_whole {
        return Err("the manifest holds a part of the relay set");
    }

    Ok(set)
}

/// Whether the key set makes the directory provisional (`REL-126`). The
/// tool then builds its chains under the relaxation of Part 3 `NET-340`,
/// as each client does: with one operator no other chain exists.
fn is_provisional(settings: &Settings) -> Result<bool, &'static str> {
    let keyset = std::fs::read(&settings.keyset).map_err(|_| "the key set does not read")?;
    let (keyset, _) = DirectoryKeySet::parse(&keyset).map_err(|_| "the key set does not parse")?;
    Ok(keyset.independent_count < umbra_core::directory::AUTHORITY_FLOOR)
}

/// The reports of one relay in one epoch.
struct Tally {
    /// The reports that name the relay.
    reports: u16,
    /// The chain of the last of them.
    chain: [[u8; 32]; 3],
    /// Whether the fault rate of the epoch ran.
    is_done: bool,
}

/// The reports of each relay in each epoch.
type Counts = BTreeMap<(u64, [u8; 32]), Tally>;

/// Drops the counts of each epoch that no later check reads.
fn prune_counts(counts: &mut Counts, now: u64) {
    let floor = (now / EPOCH_SECONDS).saturating_sub(2);
    counts.retain(|(epoch, _), _| *epoch >= floor);
}

/// Counts one report under each relay that it names. The result is whether
/// it counted.
///
/// A report whose chain names a relay outside the verified set counts
/// under none: each client can seal a report, and a chain of random hops
/// would add one key for each hop and one report against the one real
/// relay in it. The keys are thus the relays of the set in the epochs
/// that `REL-170` takes, which bounds the map.
fn count_report(
    counts: &mut Counts,
    listed: &BTreeSet<[u8; 32]>,
    report: &LinkFaultReport,
) -> bool {
    if !report.hops.iter().all(|relay| listed.contains(relay)) {
        return false;
    }

    for relay in report.hops {
        let held = counts.entry((report.epoch, relay)).or_insert(Tally {
            reports: 0,
            chain: report.hops,
            is_done: false,
        });
        held.reports = held.reports.saturating_add(1);
        held.chain = report.hops;
    }
    true
}

/// Runs the fault rate of each ended epoch once its shares exist
/// (`REL-195`): a relay that `FAULT_MIN_REPORTS` reports name, whose
/// reports over its noised chain count reach `RELAY_FAULT_RATE`, gets an
/// isolation query (`REL-080`, `REL-112`).
fn evaluate(settings: &Arc<Settings>, key: &Arc<SigningKey>, counts: &mut Counts) {
    let now = unix_now();
    prune_counts(counts, now);

    for ((epoch, relay), tally) in counts.iter_mut() {
        let ended = epoch
            .saturating_add(1)
            .saturating_mul(EPOCH_SECONDS)
            .saturating_add(SHARE_SETTLE);
        if tally.is_done || now < ended {
            continue;
        }

        tally.is_done = true;
        if tally.reports < FAULT_MIN_REPORTS {
            continue;
        }

        let (settings, key, chain) = (Arc::clone(settings), Arc::clone(key), tally.chain);
        let (epoch, relay, reports) = (*epoch, *relay, tally.reports);
        tokio::spawn(async move {
            let Ok(set) = relay_set(&settings) else {
                return;
            };
            let Some(listed) = set
                .relays
                .iter()
                .find(|listed| listed.candidate.relay_id == relay)
            else {
                return;
            };
            let Some(chains) = stats::chain_count(&settings, listed, epoch).await else {
                println!("no chain count for {} in epoch {epoch}", hex::write(&relay));
                return;
            };

            // A noised count of 0 gives the largest rate, and REL-112 is the
            // floor that holds then.
            let rate = f64::from(reports) / chains.max(1) as f64;
            println!(
                "fault rate {} epoch={epoch} reports={reports} chains={chains} rate={rate:.3}",
                hex::write(&relay)
            );
            if rate < RELAY_FAULT_RATE {
                return;
            }

            println!("isolation query on {}", hex::write(&relay));
            match isolation::isolate(&settings, &key, chain).await {
                Ok((verdict, epoch)) => isolation::record(&settings, &chain, &verdict, epoch),
                Err(cause) => eprintln!("the isolation query failed: {cause}"),
            }
        });
    }
}

/// The reports of one run, as totals. The log holds no hop of a report: the
/// three hops of a report are the chain of one client.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct ReportTotals {
    opened: u64,
    counted: u64,
    unopened: u64,
}

/// Sends `command` to the run, unless the run ends already.
fn send(commands: &Option<mpsc::UnboundedSender<Command>>, command: Command) {
    if let Some(commands) = commands {
        let _ = commands.send(command);
    }
}

/// One run: the queue, and each report until the run ends.
async fn run_once(
    settings: &Arc<Settings>,
    key: &Arc<SigningKey>,
    counts: &mut Counts,
    report_sk: &Secret<32>,
) -> Result<(), &'static str> {
    // The time comes before the read, thus a manifest that goes out between
    // the two counts as a change.
    let mut read_at = manifest_time(settings);
    let Network {
        guard,
        dial,
        chain,
        listed,
        set,
    } = relays_of(settings)?;
    let tls = tls_of(settings)?;

    let mut node = ClientNode::with_relays(
        guard,
        chain,
        RootIdentity::new(Secret::new(*settings.root_seed.expose())),
    );
    node.set_bootstrap(is_provisional(settings)?);

    // REL-185: no chain of this run holds a removed link.
    node.set_removed_links(set.removed_links.clone());

    let (commands, runtime_commands) = mpsc::unbounded_channel();
    let (runtime_updates, mut updates) = mpsc::unbounded_channel();
    // A run with no sender of commands ends.
    let mut commands = Some(commands);

    // A queue of an earlier run continues, and its address stays in the
    // manifest.
    let restored = std::fs::read(&settings.state)
        .ok()
        .and_then(|state| node.restore_report_queue(&state).ok())
        .is_some();
    if !restored {
        send(&commands, Command::MakeReportQueue);
    }

    let store = Box::new(QueueStore {
        state: settings.state.clone(),
    });
    let run = tokio::spawn(run_client(
        node,
        dial,
        tls,
        runtime_commands,
        runtime_updates,
        store,
        None,
    ));

    let report_pk = seal::public_of(report_sk);
    let mut clock = tokio::time::interval(EVALUATE_EVERY);

    // REL-208: the time of the next `NEW` after a refusal, and the wait
    // that the refusal after it takes.
    let mut again: Option<tokio::time::Instant> = None;
    let mut wait = QUEUE_RETRY;
    let mut reports = ReportTotals::default();
    let mut logged = reports;

    loop {
        let at = again.unwrap_or_else(tokio::time::Instant::now);
        let update = tokio::select! {
            update = updates.recv() => update,
            _ = clock.tick() => {
                if reports != logged {
                    println!(
                        "reports of this run: opened={} counted={} not_opened={}",
                        reports.opened, reports.counted, reports.unopened
                    );
                    logged = reports;
                }
                evaluate(settings, key, counts);

                // REL-080, REL-185: this run counts no report of a relay
                // that joined after its start, and it knows no later removed
                // link. The loop goes on to the `Offline` of the run, thus
                // no report that came before it is lost.
                if commands.is_some() && has_new_set(settings, &set, &mut read_at) {
                    println!("the manifest holds another relay set, and the run starts again");
                    commands = None;
                }
                continue;
            }
            () = tokio::time::sleep_until(at), if again.is_some() => {
                again = None;

                // ABU-048: the `NEW` goes again with the newest challenges.
                if let Some(book) = challenges(settings).await {
                    send(&commands, Command::Challenges { book, now: unix_now() });
                }
                send(&commands, Command::MakeReportQueue);
                continue;
            }
        };
        let Some(update) = update else {
            break;
        };

        match update {
            Update::Online => println!("authority online, queue restored={restored}"),
            Update::ReportQueue { address } => {
                // The signer reads this file, thus a crash must leave the
                // old address or the new one, and no part of one.
                let held = [address.as_slice(), &report_pk].concat();
                write_whole(&settings.queue, &held, false)
                    .map_err(|_| "the queue file does not write")?;
                println!("report queue made, written to {}", settings.queue.display());
            }
            Update::ReportQueueRefused(reason) => {
                let after = next_wait(&mut wait);
                println!(
                    "report queue refused: {reason:?}, the next NEW goes in {} s",
                    after.as_secs()
                );
                again = Some(umbra_ffi::runtime::deadline_after(after));
            }
            Update::LinkFault(sealed) => match LinkFaultReport::open(report_sk, &sealed) {
                Ok(report) => {
                    reports.opened = reports.opened.saturating_add(1);

                    // REL-170: a report of the current epoch or the one
                    // before it counts, and each other goes.
                    let epoch = unix_now() / EPOCH_SECONDS;
                    let is_current =
                        report.epoch == epoch || report.epoch.saturating_add(1) == epoch;
                    if is_current && count_report(counts, &listed, &report) {
                        reports.counted = reports.counted.saturating_add(1);
                    }
                }
                // REL-170: a report that does not open goes.
                Err(_) => reports.unopened = reports.unopened.saturating_add(1),
            },
            Update::Offline(ended) => {
                println!("authority offline: {ended:?}");
                break;
            }
            _ => {}
        }
    }

    drop(commands);
    let _ = run.await;
    Ok(())
}

/// The three relays of a chain in hex, the ingress first.
fn read_chain(text: &str) -> Option<[[u8; 32]; 3]> {
    let relays: Vec<[u8; 32]> = text
        .split(',')
        .map(hex::read_array::<32>)
        .collect::<Option<_>>()?;
    relays.try_into().ok()
}

/// Prints the noised chain count of one relay in one epoch (§10.8).
fn print_count(path: &str, relay: &str, epoch: &str) -> ExitCode {
    let (Some(settings), Some(relay), Ok(epoch)) = (
        read_settings(path),
        hex::read_array::<32>(relay),
        epoch.parse::<u64>(),
    ) else {
        eprintln!("usage: umbra-authority <settings file> count <relay> <epoch>");
        return ExitCode::from(2);
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::from(1);
    };

    runtime.block_on(async {
        let Ok(set) = relay_set(&settings) else {
            eprintln!("the manifest does not verify");
            return ExitCode::from(1);
        };
        let Some(listed) = set
            .relays
            .iter()
            .find(|listed| listed.candidate.relay_id == relay)
        else {
            eprintln!("the manifest names no such relay");
            return ExitCode::from(1);
        };

        match stats::chain_count(&settings, listed, epoch).await {
            Some(count) => {
                println!("chains {} epoch={epoch} noised={count}", hex::write(&relay));
                ExitCode::SUCCESS
            }
            None => {
                eprintln!(
                    "no count: an aggregator is not this program, or the relay holds no share"
                );
                ExitCode::from(1)
            }
        }
    })
}

/// The stack of the thread that reads a key. An ML-DSA-65 key needs more
/// than the 1 MiB that the main thread of Windows has.
const STACK_BYTES: usize = 16 << 20;

fn main() -> ExitCode {
    let done = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(run_main)
        .ok()
        .and_then(|thread| thread.join().ok());
    done.unwrap_or_else(|| {
        eprintln!("the main thread stopped");
        ExitCode::from(1)
    })
}

fn run_main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let (path, probe) = match arguments.as_slice() {
        [path] => (path, None),
        [path, word, relay, epoch] if word == "count" => {
            return print_count(path, relay, epoch);
        }
        [path, word, chain] if word == "probe" => match read_chain(chain) {
            Some(chain) => (path, Some(chain)),
            None => {
                eprintln!("a chain is three relay_id values in hex, with commas");
                return ExitCode::from(2);
            }
        },
        _ => {
            eprintln!("usage: umbra-authority <settings file> [probe <relay>,<relay>,<relay>]");
            return ExitCode::from(2);
        }
    };

    let Some(settings) = read_settings(path) else {
        eprintln!("the settings file does not parse");
        return ExitCode::from(2);
    };
    let settings = Arc::new(settings);

    let Some(key) = authority_key(&settings, settings.index) else {
        eprintln!("the key of the authority does not read");
        return ExitCode::from(1);
    };
    let key = Arc::new(key);

    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(16 << 20)
        .enable_all()
        .build()
    else {
        eprintln!("the runtime does not start");
        return ExitCode::from(1);
    };

    // REL-108: one query on the evidence of this authority.
    if let Some(chain) = probe {
        return runtime.block_on(async {
            match isolation::isolate(&settings, &key, chain).await {
                Ok((verdict, epoch)) => {
                    isolation::record(&settings, &chain, &verdict, epoch);
                    ExitCode::SUCCESS
                }
                Err(cause) => {
                    eprintln!("the isolation query failed: {cause}");
                    ExitCode::from(1)
                }
            }
        });
    }

    let report_sk = Secret::new(*settings.report_seed.expose());
    let mut counts = Counts::new();
    runtime.block_on(async {
        loop {
            if let Err(cause) = run_once(&settings, &key, &mut counts, &report_sk).await {
                eprintln!("{cause}");
            }
            tokio::time::sleep(RETRY).await;
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use umbra_core::directory::{
        authority::{entry_of, keyset_bytes_with, sign_manifest_under, Admission, Listing},
        descriptor::{roles, RelayDescriptor, HOST_LEN},
    };
    use umbra_ffi::runtime::OsRng;

    fn report_of(epoch: u64, hops: [[u8; 32]; 3]) -> LinkFaultReport {
        LinkFaultReport {
            epoch,
            hops,
            loops_sent: 3,
            loops_lost: 3,
        }
    }

    #[test]
    fn the_wait_for_the_next_new_grows_to_its_bound() {
        // REL-208: 30 s, then twice the wait before it, up to 15 minutes.
        let mut wait = QUEUE_RETRY;
        let seconds: Vec<u64> = (0..8).map(|_| next_wait(&mut wait).as_secs()).collect();
        assert_eq!(seconds, [30, 60, 120, 240, 480, 900, 900, 900]);
    }

    #[test]
    fn a_report_counts_only_under_relays_of_the_set() {
        let listed: BTreeSet<[u8; 32]> = [[1; 32], [2; 32], [3; 32]].into();
        let mut counts = Counts::new();

        // A chain with one hop outside the set adds no key and no report.
        let outside = report_of(7, [[1; 32], [9; 32], [3; 32]]);
        assert!(!count_report(&mut counts, &listed, &outside));
        assert!(counts.is_empty());

        let inside = report_of(7, [[1; 32], [2; 32], [3; 32]]);
        assert!(count_report(&mut counts, &listed, &inside));
        assert!(count_report(&mut counts, &listed, &inside));
        assert_eq!(counts.len(), 3);
        assert_eq!(
            counts.get(&(7, [2; 32])).map(|tally| tally.reports),
            Some(2)
        );

        // The counts of an epoch that no check reads leave at the prune.
        prune_counts(&mut counts, 10 * EPOCH_SECONDS);
        assert!(counts.is_empty());
    }

    /// The entry of the relay `seed`: an ingress relay, or a relay of layer 3.
    fn entry(seed: u8, is_ingress: bool) -> Vec<u8> {
        let mut host = [0u8; HOST_LEN];
        host[..9].copy_from_slice(b"localhost");
        let offered = if is_ingress {
            roles::INGRESS_OFFERED | roles::CHAIN
        } else {
            roles::QUEUE | roles::CHAIN
        };
        let descriptor = RelayDescriptor {
            relay_id: [0; 32],
            identity_pk: &[],
            ntor_pk: [seed; 32],
            addr_v4: [127, seed, 0, 1],
            addr_v6: [0; 16],
            port: 443,
            host,
            asn: u32::from(seed),
            jurisdiction: *b"US",
            family_id: [0; 32],
            capacity_class: 1,
            roles: offered,
            chunk_store_gib: 0,
            valid_after: 0,
            sig: &[],
        }
        .sign(&SigningKey::from_seed(Secret::new([seed; 32])), &mut OsRng)
        .unwrap();

        let listing = Listing {
            descriptor: &descriptor,
            operator_id: [1; 32],
            class: 1,
            is_ingress,
        };
        let layer = if is_ingress { 2 } else { 3 };
        entry_of(&listing, Admission::Fixed { layer }).unwrap()
    }

    /// Writes a manifest of the current epoch over `entries`, and gives the
    /// file the time `seconds`.
    fn write_manifest(settings: &Settings, entries: Vec<Vec<u8>>, seconds: u64) {
        let keys: Vec<SigningKey> = (0..7u8)
            .map(|index| SigningKey::from_seed(Secret::new([0x40 + index; 32])))
            .collect();
        let keyset = keyset_bytes_with(&keys, 1, 1).unwrap();
        let manifest = sign_manifest_under(
            &keys,
            &keyset,
            &[0, 1, 2, 3, 4, 5, 6],
            unix_now() / EPOCH_SECONDS,
            entries,
            &BlocList::v1(),
            &mut OsRng,
        )
        .unwrap();

        std::fs::write(&settings.keyset, keyset).unwrap();
        std::fs::write(&settings.manifest, manifest).unwrap();
        let time = SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
        let file = std::fs::File::options()
            .write(true)
            .open(&settings.manifest)
            .unwrap();
        file.set_modified(time).unwrap();
    }

    #[test]
    fn a_run_learns_of_a_relay_that_joined_after_its_start() {
        let work = || {
            let dir = std::env::temp_dir().join(format!("umbra-set-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let settings = Settings {
                keys: KeySource::TestSeed([0; 32]),
                index: 0,
                verdicts: dir.join("verdicts"),
                manifest: dir.join("manifest"),
                keyset: dir.join("keyset.bin"),
                ca: None,
                root_seed: Secret::new([0; 32]),
                report_seed: Secret::new([0; 32]),
                state: dir.join("state"),
                queue: dir.join("queue"),
                aggregators: Vec::new(),
                host_alias: None,
            };
            let old = vec![entry(1, true), entry(2, true), entry(3, false)];
            write_manifest(&settings, old.clone(), 1_000);
            let mut read_at = manifest_time(&settings);
            let held = relays_of(&settings).unwrap().set;
            assert!(!has_new_set(&settings, &held, &mut read_at));

            // The manifest of each hour with the same relays ends no run.
            write_manifest(&settings, old.clone(), 2_000);
            assert!(!has_new_set(&settings, &held, &mut read_at));

            // A manifest that does not read is no change, and the next one
            // with one more relay is.
            std::fs::write(&settings.manifest, b"part").unwrap();
            assert!(!has_new_set(&settings, &held, &mut read_at));
            write_manifest(&settings, [old, vec![entry(4, false)]].concat(), 3_000);
            assert!(has_new_set(&settings, &held, &mut read_at));

            // Each ingress relay gets its turn, and no other relay does.
            let guards: BTreeSet<[u8; 32]> = (0..8)
                .map(|draw| guard_of(&held, draw).unwrap().candidate.relay_id)
                .collect();
            let ingress: BTreeSet<[u8; 32]> = held
                .relays
                .iter()
                .filter(|relay| relay.candidate.ingress)
                .map(|relay| relay.candidate.relay_id)
                .collect();
            assert_eq!(guards.len(), 2);
            assert_eq!(guards, ingress);

            std::fs::remove_dir_all(&dir).unwrap();
        };

        std::thread::Builder::new()
            .stack_size(STACK_BYTES)
            .spawn(work)
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn a_hex_value_with_a_sign_is_no_value() {
        assert_eq!(hex::read_array::<32>(&"0f".repeat(32)), Some([0x0f; 32]));
        assert_eq!(hex::read_array::<32>(&"+f".repeat(32)), None);
        assert!(secret32(&"+f".repeat(32)).is_none());
    }

    #[test]
    fn the_queue_state_replaces_the_old_file_and_is_private() {
        let dir = std::env::temp_dir().join(format!("umbra-authority-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("report-queue.state");
        std::fs::write(&path, b"old").unwrap();

        // A part file of a crash, open to each user.
        std::fs::write(dir.join("report-queue.state.part"), b"crash").unwrap();
        write_private(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert!(!dir.join("report-queue.state.part").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
