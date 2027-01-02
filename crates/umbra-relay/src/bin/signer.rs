//! The signer of a directory with one operator: the seven keys of the
//! directory authorities on one machine, which signs the relay manifest of
//! each hour (Part 10 §10.5). The key set that it makes says
//! `independent_count` 1, thus each client shows the `provisional
//! directory` state (`REL-126`), and the relaxations of Part 3 `NET-340` and
//! `NET-350` hold. The keys stay off the relays.
//!
//! ```text
//! umbra-signer keygen <key directory> [<keyset epoch>]
//! umbra-signer rotate <old key directory> <new key directory> <key chain file> [<manifest file>]
//! umbra-signer sign [--force] <settings file>
//! umbra-signer measurer-cert <key directory> <measurer key file> <certificate file> [<epochs>]
//! ```
//!
//! `keygen` writes seven fresh seeds, `authority-0.seed` to
//! `authority-6.seed`, readable by their owner alone, and `keyset.bin`, the
//! key set that the app and each relay pin. It refuses a directory that
//! holds a seed already.
//!
//! `rotate` signs the key set of the new directory with each old key
//! (`REL-036`). `keygen` made that key set under the epoch after the old
//! one (`REL-037`). `rotate` adds that link to the key chain file
//! (`REL-199`). The `keys` line of the settings then names the new
//! directory, and each relay and each app walks the chain to it
//! (`REL-200`). Keep the old directory offline until each build that ships
//! its key set is gone.
//!
//! A new key set whose `independent_count` is `AUTHORITY_FLOOR` or more
//! ends the provisional directory. `rotate` then needs the manifest of the
//! current epoch as its last argument. It refuses the key set while an
//! ingress relay of that set has no chain under invariants 1 to 3 (Part 3
//! §3.4.6, `REL-142`).
//!
//! `sign` reads one `key=value` pair on each line:
//!
//! ```text
//! keys=/etc/umbra-signer/keys
//! out=/var/www/umbra/.well-known/umbra
//! keychain=/var/lib/umbra-signer/keychain
//! own_operator=<operator name>
//! relay=<descriptor file>,<operator name>,<class 0 to 3>,<ingress|middle|exit>
//! outside_relay=<descriptor file>,<operator name>,<class 0 to 3>,<ingress|middle|exit>
//! report_queue=<authority index>,<queue file>
//! verdicts=<file of verdicts>
//! results=<file of class test results>
//! class_state=<file of the listed classes>
//! admission_state=<file of the pending roots>
//! revoked=<measurer_id in hex>,<not_after epoch>
//! sybil_history=<file of the observed relay sets>
//! sybil_alerts=<file of the alerts of the last root>
//! ```
//!
//! `measurer-cert` issues the `MeasurerCert` of the public key in the
//! measurer key file (`umbra-measurer keygen` writes it), under the keys
//! of authority 5 and authority 6 (`REL-103`). The authority tool holds the
//! keys of authority 0 and authority 1 while it runs, thus the keys of
//! that tool issue no certificate. The certificate is void after the count
//! of epochs, 24 when the command names none and `MEASURER_CERT_TTL` at
//! most (`REL-070`). The command prints the
//! `measurer_id` and the `not_after` of the certificate: a `revoked` line
//! with the two values revokes it (`REL-105`), and the signer drops the
//! line from the root when `not_after` passed (`REL-106`).
//!
//! The `results` file holds one line for each class test of the measurer:
//! `<relay_id in hex> <class> <pass|fail> <epoch>`. With that line the
//! signer lists a relay at the class that the results verify, at or below
//! the class of its `relay` line. A failed test at a class takes the relay
//! below that class at the next manifest (`REL-095`), until a newer test
//! at that class or above passes. A failed test at C0 takes a relay of the
//! own operator out of the listing (`REL-197`). A class rises by one step
//! in each 168 epochs at most (`REL-001`), and the `class_state` file holds
//! the listed class of each relay and the epoch of its last step for that
//! rule. A relay of the own operator with no result keeps the class of its
//! `relay` line: this signer signs a provisional directory alone
//! (`REL-206`).
//!
//! A relay of the own operator with no passed test inside `MEASURE_STALE`
//! drops to C0 while another relay of the own operator at its place has
//! such a test and keeps that place in the root (`REL-223`, `REL-098`). An
//! ingress relay keeps its place with the ingress flag alone, thus at C1 or
//! above. The period starts at the latest of its last pass, its first
//! listing, and the last rise of its class, thus a new relay keeps its
//! class until the measurer had its time. The relay stays listed at its
//! place, thus the measurer still reaches it, and its class rises again
//! under `REL-001` after a pass. A measurer that stops moves no class,
//! because then no relay at that place has a recent pass.
//!
//! A relay of another operator takes no class that no test verified
//! (`REL-210`). Until a passed test verifies C0 for it, the signer lists it
//! as pending at C0. Its entry gives the relay its place to start, thus the
//! measurer reaches it, and no client and no relay routes through it
//! (`REL-158`). The signer places it only after that pass (`REL-197`). A
//! pass older than `MEASURE_STALE` verifies nothing (`REL-098`), thus a
//! relay that stops to answer the measurer goes back to pending. Its class
//! starts at C0 and rises under `REL-001` to the highest class that a
//! passed test verified, at or below the class of its line and of its
//! descriptor. A measurer that tests C0 alone thus keeps it at C0, and an
//! entry relay of another operator then gets no ingress flag.
//!
//! The `relay` line repeats. Its last field is the place of the relay: the
//! ingress role, layer 2, or layer 3. The `own_operator` line names the
//! operator of this signer. The signer sets the layer of each relay of that
//! operator and lists it placed at once (`REL-198`). A network of four chain
//! relays of that operator thus gets one at layer 2 and three at layer 3 in
//! place of the draw of a hash. With no `own_operator` line, each `relay`
//! line is of the operator of the signer. The signer refuses to place a
//! relay under a key set of `AUTHORITY_FLOOR` independent keys or more.
//!
//! An `outside_relay` line names a relay of another operator, whatever the
//! name of its operator. The owner sets that name from the dossier
//! (`REL-128`), thus a name in a request never makes a relay one of the own
//! operator. The signer leaves out an `outside_relay` line that names the
//! own operator. A `relay` line with the name of another operator is a
//! relay of another operator too.
//!
//! A relay of another operator takes the admission of Part 10 §10.5.4 and
//! the staging of §10.7.1:
//!
//! 1. The first root that the signer publishes for it lists it as pending
//!    (`REL-156`). No client and no relay routes through it (`REL-158`).
//! 2. It stays pending for 4 days, `CHAIN_STAGING_EPOCHS`, and until a
//!    passed test verifies C0 for it.
//! 3. Then the signer places it in the layer that the hash of §10.5.4 gives
//!    under the seed of the first root that listed it as pending
//!    (`REL-060`). The place of its line sets no layer. A relay that offers
//!    the ingress role takes layer 2. A relay that goes back to pending
//!    takes the same layer again.
//! 4. A relay with the place `ingress` gets the ingress flag after 14 days,
//!    `INGRESS_STAGING_EPOCHS`, when its class is C1 or above (`REL-130`).
//!    Before that it is a relay of the chain population, and steps 1 to 3
//!    apply to it.
//!
//! The `admission_state` file holds one line for each relay of another
//! operator: `<relay_id in hex> <seed in hex> <epoch>`, of the first root
//! that listed it as pending. The seed is the hash of that root with its
//! signatures (`layer_seed`). A line of an earlier signer holds the `root`
//! field of that root, and the relay keeps the layer that it gives
//! (`REL-060`). Settings with a relay of another operator need the
//! `admission_state` line. A new key gives a new `relay_id`, thus a new
//! admission. The line of a relay that left the settings leaves the file.
//!
//! A fault of a relay of another operator leaves that relay out of the
//! root, and the standard error says why. The run goes on, thus one bad
//! line from a request stops no manifest. A relay that copies the `family_id`
//! of another operator is such a fault (`REL-235`). Of two lines with one `relay_id`,
//! the first one stays, and the relays of the own operator come first. A
//! fault of a relay of the own operator stops the run.
//!
//! The output directory takes `manifest`, served at
//! `/.well-known/umbra/manifest`, and `keyset.bin`. Each file is written
//! under another name and renamed, thus a reader never sees half of one.
//! A timer runs `sign` each hour; a root is valid for three hours
//! (`CONSENSUS_VALIDITY`).
//!
//! An epoch takes one root (`REL-160`). A client that holds a root rejects
//! a second one of the same epoch, and two digests for one epoch read as an
//! equivocation (`REL-161`). Thus `sign` leaves the published files as they
//! are when the output directory holds a manifest of the current epoch
//! already. It then prints a line with `kept=same` when that manifest holds
//! the same relay set. It prints a line with `kept=other` when the settings
//! changed since, and the next epoch signs the new set. `sign --force`
//! signs a second root for the epoch. Use it to take a relay out now, and
//! accept that warning. The `class_state` file and the `admission_state`
//! file change only when a root goes out, thus a pending root in the file is
//! a published one. A run that stopped between the manifest and the
//! `admission_state` file leaves no line of a new relay. The next run then
//! takes that line from the manifest.
//!
//! A file of the verdicts, the results, the classes, or the pending roots
//! that is not there yet is empty. A run stops when such a file does not
//! read, and when a line of the verdicts or of a state file does not parse.
//! An empty file in its place would list an expelled relay again, and it would
//! start each admission again.
//!
//! The `sybil_history` line starts the Sybil detection of Part 10 §10.7.2.
//! When a root goes out, the signer adds the relay set of that root to the
//! history file, and it drops each set older than `SYBIL_WINDOW`. The four
//! detectors of `umbra_relay::sybil` then read the history. The standard
//! error takes one line for each alert, and the `sybil_alerts` file takes
//! the alerts of this root alone. An alert goes to a person, and the signer
//! removes no relay for it. A fault of the detection stops no manifest. The
//! signer moves a history file that does not parse to the same name with
//! `.unreadable`, and it starts a new history.
//!
//! A relay with the attachment role declares `CHUNK_STORE_MIN` or more
//! (Part 12 `ATT-088`). The bootstrap period of Part 3 `NET-340` relaxes
//! that floor: under a provisional directory a relay may declare less. This
//! signer signs a provisional directory alone, thus it applies no floor. It
//! applies no family ceiling and no ASN ceiling either (`REL-211`).

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::arithmetic_side_effects))]

use std::{
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};

use umbra_core::directory::{
    authority::{entry_of, keyset_bytes_with, sign_manifest_revoking, Admission, Listing},
    bloc::BlocList,
    descriptor::{roles, RelayDescriptor, RelayEntry},
    layer::layer_seed,
    manifest::{RelayManifest, RelaySet},
    measure::{
        issue_cert, staged_class, tested_class, verified_class, ClassResult, Staged, MEASURE_STALE,
    },
    path::{select, Candidate, INGRESS_CLASS_MIN},
    removal::{peel, LinkRemoval, LINK_REMOVALS_MAX, LINK_REMOVAL_EPOCHS},
    report::{ReportQueue, QUEUE_ADDRESS_LEN},
    root::{Consensus, DirectoryKeySet, DirectoryRoot},
    AUTHORITY_COUNT, AUTHORITY_FLOOR, EPOCH_SECONDS, MEASURER_REVOKE_MAX,
};
use umbra_crypto::{
    hash::sha3_256, hex, rand_core::TryRng, secret::Secret, sign::SigningKey, zeroize::Zeroizing,
};
use umbra_relay::{
    server::OsRng,
    sybil::{self, Observation, Observed},
};

/// The epoch of the first key set.
const FIRST_KEYSET_EPOCH: u64 = 1;
/// The one operator of a provisional directory.
const INDEPENDENT_COUNT: u8 = 1;

fn seed_path(dir: &Path, index: usize) -> PathBuf {
    dir.join(format!("authority-{index}.seed"))
}

/// Writes `bytes` to `path` under a temporary name, then renames it.
fn write_whole(path: &Path, bytes: &[u8], secret: bool) -> Result<(), &'static str> {
    let temporary = path.with_extension("part");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = secret;

    let mut file = options
        .open(&temporary)
        .map_err(|_| "a file does not open for writing")?;

    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| "a file does not take its bytes")?;

    std::fs::rename(&temporary, path).map_err(|_| "a file does not take its name")
}

/// The bytes of the file at `path`, or none when no such file exists. Each
/// other fault is an error, thus no caller takes a fault for a new file.
fn read_if_there(path: &Path) -> Result<Option<Vec<u8>>, &'static str> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(fault) if fault.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(fault) => {
            eprintln!("{}: {fault}", path.display());
            Err("a file of the signer is there and does not read")
        }
    }
}

/// As `read_if_there`, as text. A file that does not exist yet is empty.
fn read_held(path: &Path) -> Result<String, &'static str> {
    let bytes = read_if_there(path)?.unwrap_or_default();
    String::from_utf8(bytes).map_err(|_| {
        eprintln!("{}: the file is no text", path.display());
        "a file of the signer holds no text"
    })
}

fn keygen(dir: &Path, keyset_epoch: u64) -> Result<(), &'static str> {
    let holds_any = std::fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_some());
    if holds_any || dir.is_file() {
        return Err("the key directory holds a file already");
    }

    // The keys go into a new directory beside the one named and take its
    // name at the end. Thus a keygen that stops half-way leaves no key
    // there. This run makes the random name of that directory, thus the
    // tool deletes no directory that it did not make.
    let mut tag = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut tag)
        .map_err(|_| "the system gives no randomness")?;

    let name = dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("the key directory has no name")?;
    let staging = dir.with_file_name(format!(".{name}.keygen-{}", hex::write(&tag)));

    if let Some(parent) = staging.parent().filter(|path| !path.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|_| "the key directory does not open")?;
    }

    std::fs::create_dir(&staging).map_err(|_| "the key directory does not open")?;

    let made = fill_keys(&staging, keyset_epoch).and_then(|keyset| {
        // An empty directory of that name gives way to the keys.
        let _ = std::fs::remove_dir(dir);
        std::fs::rename(&staging, dir).map_err(|_| "the key directory does not take its name")?;
        Ok(keyset)
    });

    let keyset = match made {
        Ok(keyset) => keyset,
        Err(cause) => {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(cause);
        }
    };

    println!(
        "keyset={} bytes sha3-256={}",
        keyset.len(),
        hex::write(&sha3_256(&[&keyset]))
    );

    Ok(())
}

/// Writes seven fresh seeds and their key set into `staging`, a directory
/// that this run made, and returns the key set.
fn fill_keys(staging: &Path, keyset_epoch: u64) -> Result<Vec<u8>, &'static str> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(staging, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| "the key directory takes no mode")?;
    }

    let mut keys = Vec::with_capacity(AUTHORITY_COUNT);
    for index in 0..AUTHORITY_COUNT {
        let mut seed = Secret::<32>::zeroed();
        OsRng
            .try_fill_bytes(seed.expose_mut())
            .map_err(|_| "the system gives no randomness")?;
        // `Zeroizing` wipes the hex form of the seed after its file took it.
        let text = Zeroizing::new(hex::write(seed.expose()));
        write_whole(&seed_path(staging, index), text.as_bytes(), true)?;
        keys.push(SigningKey::from_seed(seed));
    }

    let keyset = keyset_bytes_with(&keys, keyset_epoch, INDEPENDENT_COUNT)
        .map_err(|_| "the key set does not build")?;
    write_whole(&staging.join("keyset.bin"), &keyset, false)?;
    Ok(keyset)
}

fn read_keys(dir: &Path) -> Result<(Vec<SigningKey>, Vec<u8>), &'static str> {
    let mut keys = Vec::with_capacity(AUTHORITY_COUNT);
    for index in 0..AUTHORITY_COUNT {
        // The tool wipes the text and the seed when the key holds the seed.
        let text = Zeroizing::new(
            std::fs::read_to_string(seed_path(dir, index))
                .map_err(|_| "a seed file does not read")?,
        );
        let seed =
            Zeroizing::new(hex::read_array::<32>(text.trim()).ok_or("a seed file does not parse")?);
        keys.push(SigningKey::from_seed(Secret::new(*seed)));
    }

    let keyset = std::fs::read(dir.join("keyset.bin")).map_err(|_| "keyset.bin does not read")?;

    // The key set on the disk names these keys, or a client rejects each
    // root that the signer makes.
    let (parsed, _) = DirectoryKeySet::parse(&keyset).map_err(|_| "keyset.bin does not parse")?;
    let named = keys
        .iter()
        .zip(parsed.keys.iter())
        .all(|(key, public)| key.verifying_key().to_bytes().as_slice() == *public);

    if !named || parsed.keys.len() != AUTHORITY_COUNT {
        return Err("keyset.bin names other keys than the seeds");
    }

    Ok((keys, keyset))
}

/// Whether `new` is the epoch that follows `old` (`REL-037`). A client
/// rejects a key set at or below the epoch that it holds. It also rejects
/// one more than one above it.
fn is_next_epoch(old: u64, new: u64) -> bool {
    old.checked_add(1) == Some(new)
}

/// The first ingress relay of `candidates` from which no chain satisfies
/// invariants 1 to 3 of Part 3 §3.4.6 (`REL-142`). The search tries each
/// chain with the relaxation of `NET-200` and without it. The test is the
/// selection of a client outside a provisional directory, thus a set that
/// passes gives each client a chain.
fn ingress_with_no_chain(candidates: &[Candidate]) -> Option<[u8; 32]> {
    candidates
        .iter()
        .filter(|candidate| candidate.ingress)
        .find(|ingress| select(ingress, candidates).is_err())
        .map(|ingress| ingress.relay_id)
}

/// Whether the authorities may state `independent_count` over the relay set
/// `candidates` (`REL-142`). A count below `AUTHORITY_FLOOR` keeps the
/// directory provisional, and each relay set stands under it. A count at
/// the floor or above ends the bootstrap relaxation of each client. It thus
/// needs a chain from each ingress relay. A set with no ingress relay gives
/// no client a chain.
fn count_stands(independent_count: u8, candidates: &[Candidate]) -> bool {
    independent_count < AUTHORITY_FLOOR
        || (candidates.iter().any(|candidate| candidate.ingress)
            && ingress_with_no_chain(candidates).is_none())
}

/// The relays of the manifest at `path`, which must verify under `keyset`
/// at `now` and hold the whole relay set.
fn candidates_of(path: &Path, keyset: &[u8], now: u64) -> Result<Vec<Candidate>, &'static str> {
    let bytes = std::fs::read(path).map_err(|_| "the manifest file does not read")?;
    let (keyset, _) = DirectoryKeySet::parse(keyset).map_err(|_| "keyset.bin does not parse")?;
    let mut consensus = Consensus::new(keyset, 0).map_err(|_| "the key set gives no consensus")?;
    let manifest = RelayManifest::parse(&bytes).map_err(|_| "the manifest does not parse")?;
    let set = RelaySet::accept(&mut consensus, &manifest, &BlocList::v1(), now).map_err(|_| {
        "the manifest does not verify under the old key set; give the one of this epoch"
    })?;

    if !set.is_whole {
        return Err("the manifest holds a part of the relay set");
    }

    Ok(set.relays.iter().map(|relay| relay.candidate).collect())
}

/// Signs the key set of `new` under each key of `old` (`REL-036`), and adds
/// the link to the key chain at `chain` (`REL-199`). `manifest` is the file
/// of the current manifest, which a new key set at `AUTHORITY_FLOOR` needs
/// (`REL-142`).
fn rotate(
    old: &Path,
    new: &Path,
    chain: &Path,
    manifest: Option<&Path>,
) -> Result<(), &'static str> {
    let (old_keys, old_keyset) = read_keys(old)?;
    let (_, new_keyset) = read_keys(new)?;

    let (old_parsed, _) =
        DirectoryKeySet::parse(&old_keyset).map_err(|_| "the old keyset.bin does not parse")?;
    let (new_parsed, _) =
        DirectoryKeySet::parse(&new_keyset).map_err(|_| "the new keyset.bin does not parse")?;

    // REL-037: a client takes the next epoch alone, thus a set of another
    // epoch would leave each client at the old set.
    if !is_next_epoch(old_parsed.keyset_epoch, new_parsed.keyset_epoch) {
        return Err(
            "the new key set needs the epoch of the old one plus 1, or each client \
             rejects it (REL-037): keygen <dir> <epoch>",
        );
    }

    // REL-142: the count rises to the floor only over a relay set that
    // carries a chain from each ingress relay.
    if new_parsed.independent_count >= AUTHORITY_FLOOR {
        let manifest = manifest.ok_or(
            "a key set of AUTHORITY_FLOOR independent keys or more needs the manifest of \
             this epoch (REL-142): rotate <old> <new> <key chain file> <manifest file>",
        )?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "the clock is before 1970")?
            .as_secs();

        let candidates = candidates_of(manifest, &old_keyset, now)?;

        if !count_stands(new_parsed.independent_count, &candidates) {
            return Err(
                "the relay set holds an ingress relay with no chain of three operators, \
                 two blocs and three networks, thus independent_count stays below \
                 AUTHORITY_FLOOR (REL-142)",
            );
        }
    }

    let link = umbra_core::directory::keychain::sign_keyset(&old_keys, &new_keyset, &mut OsRng)
        .map_err(|_| "the new key set does not sign")?;

    let held = read_if_there(chain)?;
    let mut links: Vec<&[u8]> = match &held {
        Some(bytes) => umbra_core::directory::keychain::links(bytes)
            .map_err(|_| "the key chain file does not parse")?,
        None => Vec::new(),
    };

    // A rotation runs one time: a chain that reaches this epoch takes no
    // second link of it.
    let reached = links.iter().any(|held| {
        DirectoryKeySet::parse(held)
            .is_ok_and(|(set, _)| set.keyset_epoch >= new_parsed.keyset_epoch)
    });

    if reached {
        return Err("the key chain reaches that epoch already");
    }

    links.push(&link);
    let encoded =
        umbra_core::directory::keychain::encode(&links).map_err(|_| "the key chain is full")?;

    // The chain walks from the old set to the new one, as each client will.
    umbra_core::directory::keychain::advance(&old_keyset, &encoded)
        .ok()
        .filter(|reached| *reached == new_keyset)
        .ok_or("the key chain does not reach the new key set")?;

    write_whole(chain, &encoded, false)?;

    println!(
        "keychain links={} newest epoch={}",
        links.len(),
        new_parsed.keyset_epoch
    );
    Ok(())
}

/// The place of one relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    Ingress,
    Middle,
    Exit,
}

struct Admitted {
    /// The descriptor file, which the log names.
    file: String,
    descriptor: Vec<u8>,
    operator_id: [u8; 32],
    class: u8,
    place: Place,
    /// The line is an `outside_relay` line: a relay of another operator,
    /// whatever the name of its operator.
    outside: bool,
}

/// An opaque value for each beneficial control (`REL-128`).
fn operator_id_of(name: &str) -> [u8; 32] {
    sha3_256(&[b"umbra/operator", name.as_bytes()])
}

fn read_relay(value: &str, outside: bool) -> Option<Admitted> {
    let [file, operator, class, place]: [&str; 4] =
        value.split(',').collect::<Vec<_>>().try_into().ok()?;
    Some(Admitted {
        file: file.to_owned(),
        descriptor: std::fs::read(file).ok()?,
        operator_id: operator_id_of(operator),
        class: class.parse().ok()?,
        place: match place {
            "ingress" => Place::Ingress,
            "middle" => Place::Middle,
            "exit" => Place::Exit,
            _ => return None,
        },
        outside,
    })
}

/// The life of a certificate that `measurer-cert` issues when the command
/// names none, in consensus epochs. A run of the measurer takes minutes.
const CERT_EPOCHS: u64 = 24;

/// Issues the `MeasurerCert` of the key in `key_file` under two authority
/// keys of `dir`, and writes it to `out` (`REL-070`, `REL-103`).
fn measurer_cert(
    dir: &Path,
    key_file: &Path,
    out: &Path,
    lifetime: u64,
) -> Result<(), &'static str> {
    let (keys, _) = read_keys(dir)?;

    let text =
        std::fs::read_to_string(key_file).map_err(|_| "the measurer key file does not read")?;
    let text = text.trim();
    let mut public = Vec::with_capacity(text.len() / 2);
    for index in (0..text.len()).step_by(2) {
        let pair = text
            .get(index..index.saturating_add(2))
            .ok_or("the measurer key file does not parse")?;
        public.push(
            u8::from_str_radix(pair, 16).map_err(|_| "the measurer key file does not parse")?,
        );
    }

    let mut measurer_id = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut measurer_id)
        .map_err(|_| "no random value")?;

    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "the clock is before 1970")?
        .as_secs()
        / EPOCH_SECONDS;

    let signers: Vec<(u8, &SigningKey)> = (0u8..).zip(keys.iter()).skip(5).collect();
    let cert = issue_cert(measurer_id, &public, epoch, lifetime, &signers, &mut OsRng).map_err(
        |_| "the certificate does not issue: the key is no ML-DSA-65 key, or the life is above MEASURER_CERT_TTL",
    )?;

    write_whole(out, &cert, false)?;

    println!(
        "measurer_id={} not_after={}",
        hex::write(&measurer_id),
        epoch.saturating_add(lifetime)
    );
    Ok(())
}

/// The listed class of each relay and the epoch of its last step, as the
/// `class_state` file holds them: `<relay_id in hex> <class> <epoch>`.
type ClassState = std::collections::BTreeMap<[u8; 32], Staged>;

/// The class state of `text`, or none when a line does not parse.
fn read_class_state(text: &str) -> Option<ClassState> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let mut words = line.split_whitespace();
            let relay = hex::read_array::<32>(words.next()?)?;
            let class = words.next()?.parse().ok()?;
            let stepped_at = words.next()?.parse().ok()?;
            Some((relay, Staged { class, stepped_at }))
        })
        .collect()
}

fn class_state_text(state: &ClassState) -> String {
    state
        .iter()
        .map(|(relay, staged)| {
            format!(
                "{} {} {}\n",
                hex::write(relay),
                staged.class,
                staged.stepped_at
            )
        })
        .collect()
}

/// The class that a manifest of `epoch` lists for the relay `relay_id` of
/// the declared class `declared`, or none for a relay that the results
/// take out of the listing (`REL-197`). A relay that `lapsed` takes C0
/// (`REL-223`). The state takes the listed class and the epoch of its last
/// step (`REL-001`, `REL-095`).
fn listed_class(
    relay_id: &[u8; 32],
    declared: u8,
    results: &[ClassResult],
    state: &mut ClassState,
    epoch: u64,
    lapsed: bool,
) -> Option<u8> {
    let before = state.get(relay_id).copied();

    match verified_class(relay_id, declared, results) {
        Some(verified) => {
            let verified = if lapsed { 0 } else { verified };
            let staged = staged_class(before, verified, epoch);
            state.insert(*relay_id, staged);
            Some(staged.class)
        }
        None => {
            // The relay comes back at C0, and it rises from there.
            state.insert(
                *relay_id,
                Staged {
                    class: 0,
                    stepped_at: before.map_or(epoch, |before| before.stepped_at),
                },
            );
            None
        }
    }
}

/// Whether the relay `relay_id` of the own operator, `relay`, has a passed
/// test inside `MEASURE_STALE` at `epoch` and keeps its place in the root of
/// `epoch` (`REL-223`). The relay has a recent pass, thus it does not lapse,
/// and its listed class comes from `state` and the results alone.
fn keeps_tested_place(
    relay_id: &[u8; 32],
    relay: &Admitted,
    results: &[ClassResult],
    state: &ClassState,
    epoch: u64,
) -> bool {
    if tested_class(relay_id, relay.class, results, epoch).is_none() {
        return false;
    }

    let Some(verified) = verified_class(relay_id, relay.class, results) else {
        return false;
    };
    let listed = staged_class(state.get(relay_id).copied(), verified, epoch).class;

    // §10.6.1: an ingress relay below C1 has no flag, thus it does not
    // serve the place of a relay that lapses.
    relay.place != Place::Ingress || listed >= INGRESS_CLASS_MIN
}

/// Whether the relay `relay_id` of the own operator has no passed test
/// inside `MEASURE_STALE` at `epoch` (`REL-223`). The period runs from the
/// latest of its last pass, its first listing, and the last rise of its
/// class, which `state` holds. A relay that `state` does not hold is new,
/// thus it has not lapsed.
fn has_lapsed(
    relay_id: &[u8; 32],
    results: &[ClassResult],
    state: &ClassState,
    epoch: u64,
) -> bool {
    let reported = results.iter().any(|result| {
        result.relay_id == *relay_id
            && result.passed
            && epoch.saturating_sub(result.epoch) < MEASURE_STALE
    });
    let listed_long = state
        .get(relay_id)
        .is_some_and(|held| epoch.saturating_sub(held.stepped_at) >= MEASURE_STALE);

    !reported && listed_long
}

/// The class that a manifest of `epoch` lists for the relay `relay_id` of
/// another operator, or none while no passed test of the last
/// `MEASURE_STALE` epochs verifies C0 for it (`REL-210`, `REL-098`). The
/// first class is C0, and it rises under `REL-001` to the highest class
/// that a passed test verified, at or below `declared`.
fn tested_listing(
    relay_id: &[u8; 32],
    declared: u8,
    results: &[ClassResult],
    state: &mut ClassState,
    epoch: u64,
) -> Option<u8> {
    let Some(tested) = tested_class(relay_id, declared, results, epoch) else {
        // A relay that comes back starts at C0 again.
        state.remove(relay_id);
        return None;
    };

    let first = Staged {
        class: 0,
        stepped_at: epoch,
    };
    let before = state.get(relay_id).copied().unwrap_or(first);
    let staged = staged_class(Some(before), tested, epoch);
    state.insert(*relay_id, staged);
    Some(staged.class)
}

/// The staging of the chain role and the queue role, in epochs: 4 days
/// (Part 10 §10.7.1). A relay of another operator stays pending for it.
const CHAIN_STAGING_EPOCHS: u64 = 4 * 86_400 / EPOCH_SECONDS;
/// The staging of the ingress layer, in epochs: 14 days (Part 10 §10.7.1).
const INGRESS_STAGING_EPOCHS: u64 = 14 * 86_400 / EPOCH_SECONDS;

/// The first root that listed a relay as pending (`REL-156`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingRoot {
    /// The seed of the layer function under that `DirectoryRoot`, which
    /// `layer_seed` gives. A line of an earlier signer holds its `root`
    /// field.
    root: [u8; 32],
    /// Its epoch.
    epoch: u64,
}

/// The first pending root of each relay of another operator, as the
/// `admission_state` file holds them: `<relay_id in hex> <seed in hex>
/// <epoch>`.
type AdmissionState = std::collections::BTreeMap<[u8; 32], PendingRoot>;

/// The admission state of `text`, or none when a line does not parse.
fn read_admission_state(text: &str) -> Option<AdmissionState> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let mut words = line.split_whitespace();
            let relay = hex::read_array::<32>(words.next()?)?;
            let root = hex::read_array::<32>(words.next()?)?;
            let epoch = words.next()?.parse().ok()?;
            Some((relay, PendingRoot { root, epoch }))
        })
        .collect()
}

fn admission_state_text(state: &AdmissionState) -> String {
    state
        .iter()
        .map(|(relay, first)| {
            format!(
                "{} {} {}\n",
                hex::write(relay),
                hex::write(&first.root),
                first.epoch
            )
        })
        .collect()
}

/// Adds to `state` each relay that the manifest `published` lists as pending
/// and that `state` does not hold. The signer writes the manifest before the
/// state, thus a run that stopped between the two leaves such a relay. The
/// next root would else count as its first pending root (`REL-060`).
fn add_published(state: &mut AdmissionState, published: &RelayManifest<'_>) {
    let Ok(root) = DirectoryRoot::parse(published.root) else {
        return;
    };
    let first = PendingRoot {
        root: layer_seed(published.root),
        epoch: root.epoch,
    };

    for proven in &published.entries {
        if let Ok(entry) = RelayEntry::parse(proven.entry) {
            if entry.pending() {
                state.entry(entry.descriptor.relay_id).or_insert(first);
            }
        }
    }
}

/// How a root lists one relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stage {
    admission: Admission,
    /// The `is_ingress` of its `Listing`.
    is_ingress: bool,
}

/// The stage of a relay of the place `place` in a root of `epoch`. A relay
/// of the own operator takes its place at once (`REL-198`). A relay of
/// another operator is pending until `CHAIN_STAGING_EPOCHS` passed since
/// its first pending root `first`, and it then takes the layer of that root
/// (`REL-060`). It gets the ingress flag after `INGRESS_STAGING_EPOCHS`.
fn stage_of(own: bool, place: Place, first: Option<&PendingRoot>, epoch: u64) -> Stage {
    if own {
        let admission = match place {
            Place::Exit => Admission::Fixed { layer: 3 },
            Place::Ingress | Place::Middle => Admission::Fixed { layer: 2 },
        };
        return Stage {
            admission,
            is_ingress: place == Place::Ingress,
        };
    }

    let Some(first) = first else {
        return Stage {
            admission: Admission::Pending,
            is_ingress: false,
        };
    };

    // A clock that went back gives a stage of 0 epochs, not a wrap.
    let staged = epoch.saturating_sub(first.epoch);
    let admission = if staged >= CHAIN_STAGING_EPOCHS {
        Admission::Placed {
            root: first.root,
            epoch: first.epoch,
        }
    } else {
        Admission::Pending
    };
    Stage {
        admission,
        is_ingress: place == Place::Ingress && staged >= INGRESS_STAGING_EPOCHS,
    }
}

/// The admission state after a root of `epoch` with the layer seed `root`
/// went out. `outside` holds each relay of another operator in the
/// settings, and `listed` those of them that the root lists. A held line
/// stays. A listed relay with no line takes this root as its first pending
/// root. A relay that left the settings, or took a new key, loses its line.
fn next_admission_state(
    held: &AdmissionState,
    outside: &[[u8; 32]],
    listed: &[[u8; 32]],
    root: [u8; 32],
    epoch: u64,
) -> AdmissionState {
    outside
        .iter()
        .filter_map(|relay_id| {
            let first = held.get(relay_id).copied().or_else(|| {
                listed
                    .contains(relay_id)
                    .then_some(PendingRoot { root, epoch })
            })?;
            Some((*relay_id, first))
        })
        .collect()
}

/// The expelled relay or the removed link of one line of the verdict file, or
/// none when the line does not parse.
fn read_verdict(line: &str) -> Option<(Option<[u8; 32]>, Option<LinkRemoval>)> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let relay = |word: &str| hex::read_array::<32>(word);

    match words.as_slice() {
        [] | ["held", ..] => Some((None, None)),
        ["expel", expelled] => Some((Some(relay(expelled)?), None)),
        // An earlier authority tool wrote no epoch. The life of such a
        // removal ended long ago.
        ["link", one, other] => relay(one).and(relay(other)).map(|_| (None, None)),
        ["link", one, other, epoch] => {
            let removal = LinkRemoval::of(epoch.parse().ok()?, relay(one)?, relay(other)?);
            Some((None, Some(removal)))
        }
        _ => None,
    }
}

/// The expelled relays and the removed links of the verdict file `text`. The
/// authority tool adds one line for each verdict, thus the last line can be
/// one that it did not end yet. Each other line that does not parse is an
/// error: it can be a verdict, and the root would list an expelled relay
/// again (`REL-083`).
fn read_verdicts(text: &str) -> Result<(Vec<[u8; 32]>, Vec<LinkRemoval>), &'static str> {
    let mut expelled = Vec::new();
    let mut removed = Vec::new();

    for line in text.split_inclusive('\n') {
        match read_verdict(line) {
            Some((relay, link)) => {
                expelled.extend(relay);
                removed.extend(link);
            }
            None if line.ends_with('\n') => {
                eprintln!("this line of the verdicts does not parse: {}", line.trim());
                return Err("a line of the verdicts does not parse");
            }
            None => {}
        }
    }

    Ok((expelled, removed))
}

/// Whether the verdict `removal` is inside its life at `epoch`
/// (`REL-183`). A verdict of a later epoch is not, and an epoch near the end
/// of its range wraps nothing.
fn in_life(removal: &LinkRemoval, epoch: u64) -> bool {
    removal.epoch <= epoch && removal.epoch.saturating_add(LINK_REMOVAL_EPOCHS) >= epoch
}

/// The removed links of `removed` that a manifest of `epoch` carries
/// (`REL-183`), and the count of those that found no room. The manifest
/// carries each link one time, with the newest of its verdicts inside their
/// life. It carries no link of a relay in `expelled`, which the manifest
/// lists no more. A manifest takes `LINK_REMOVALS_MAX` at the most, and
/// each client rejects one above it, thus the newest stay.
///
/// The verdicts outside their life leave first. Before this, the newest
/// verdict of a link took the place of each other one first. A verdict of
/// a later epoch beside a live one of the same link then left the manifest
/// with no removal of that link.
fn live_removals(
    removed: &[LinkRemoval],
    expelled: &[[u8; 32]],
    epoch: u64,
) -> (Vec<LinkRemoval>, usize) {
    let mut live: Vec<LinkRemoval> = removed
        .iter()
        .filter(|removal| in_life(removal, epoch))
        .filter(|removal| {
            !expelled.contains(&removal.relay_a) && !expelled.contains(&removal.relay_b)
        })
        .copied()
        .collect();

    let by_link = |one: &LinkRemoval, other: &LinkRemoval| {
        (one.relay_a, one.relay_b, other.epoch).cmp(&(other.relay_a, other.relay_b, one.epoch))
    };

    live.sort_by(by_link);
    live.dedup_by(|one, other| one.relay_a == other.relay_a && one.relay_b == other.relay_b);

    let over = live.len().saturating_sub(LINK_REMOVALS_MAX);
    if over > 0 {
        live.sort_by(|one, other| other.epoch.cmp(&one.epoch).then(by_link(one, other)));
        live.truncate(LINK_REMOVALS_MAX);
        live.sort_by(by_link);
    }

    (live, over)
}

/// What the output directory holds for the epoch of a fresh manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Published {
    /// No manifest of that epoch.
    Nothing,
    /// A manifest of that epoch whose root signs the same fields.
    Same,
    /// A manifest of that epoch with another relay set, key set, or count
    /// of report queues or removed links.
    Other,
}

/// Compares the manifest `held` of the output directory with `fresh`
/// (`REL-160`). A file that does not parse counts as no manifest, thus a
/// damaged one gives way to the fresh one.
fn published(held: Option<&[u8]>, fresh: &[u8]) -> Published {
    let read = |bytes| {
        let manifest = RelayManifest::parse(bytes).ok()?;
        let root = DirectoryRoot::parse(manifest.root).ok()?;
        Some((
            root.epoch,
            root.digest(),
            manifest.queues.len(),
            manifest.removals.len(),
        ))
    };

    let (Some(held), Some(fresh)) = (held.and_then(read), read(fresh)) else {
        return Published::Nothing;
    };

    if held.0 != fresh.0 {
        Published::Nothing
    } else if held == fresh {
        // The signatures differ at each run and the digest does not. The
        // queues and the removals sit outside the root, thus their counts
        // stand in for them.
        Published::Same
    } else {
        Published::Other
    }
}

/// What one run of `sign` holds for each relay that it lists.
struct SignRun<'a> {
    epoch: u64,
    results: Option<&'a [ClassResult]>,
    admission_held: &'a AdmissionState,
    expelled: &'a [[u8; 32]],
    /// The places of the relays of the own operator that a passed test
    /// inside `MEASURE_STALE` verified and that the root keeps (`REL-223`).
    tested_places: &'a [Place],
}

/// The descriptor of `relay`, whose `relay_id` no relay line of `seen`
/// holds.
fn descriptor_of<'a>(
    relay: &'a Admitted,
    own_operator: Option<[u8; 32]>,
    seen: &[[u8; 32]],
) -> Result<RelayDescriptor<'a>, &'static str> {
    // REL-128: the owner sets the operator of an outside relay from its
    // dossier. The name of the own operator there is a false declaration,
    // and it would give the relay the operator_id of the project.
    if relay.outside && own_operator == Some(relay.operator_id) {
        return Err("an outside_relay line names the own operator");
    }

    let descriptor =
        RelayDescriptor::parse(&relay.descriptor).map_err(|_| "a descriptor does not parse")?;

    // REL-055: a root lists each relay one time. The relays of the own
    // operator come first, thus a copy of one of their descriptors in a
    // request gives way.
    if seen.contains(&descriptor.relay_id) {
        return Err("two relay lines hold one relay_id");
    }

    Ok(descriptor)
}

/// The `relay_id` and the `family_id` of each entry of `manifest`.
fn families_of(manifest: &RelayManifest<'_>) -> Vec<([u8; 32], [u8; 32])> {
    manifest
        .entries
        .iter()
        .filter_map(|proven| RelayEntry::parse(proven.entry).ok())
        .map(|entry| (entry.descriptor.relay_id, entry.descriptor.family_id))
        .collect()
}

/// The `operator_id` that each nonzero `family_id` belongs to (`REL-235`).
type FamilyHolders = std::collections::BTreeMap<[u8; 32], [u8; 32]>;

/// The operator of each family of `relays`, which holds the relays of the own
/// operator first. `published` holds the families of the last root, and
/// `admission` the first pending root of each relay of another operator. The
/// order of the lines alone would give a family to an admitted operator that
/// later copies the value of a newer one.
fn family_holders(
    relays: &[&Admitted],
    is_own: impl Fn(&Admitted) -> bool,
    own_operator: Option<[u8; 32]>,
    expelled: &[[u8; 32]],
    published: &[([u8; 32], [u8; 32])],
    admission: &AdmissionState,
) -> FamilyHolders {
    let mut first = std::collections::BTreeMap::new();

    for (line, relay) in relays.iter().enumerate() {
        let Ok(descriptor) = descriptor_of(relay, own_operator, &[]) else {
            continue;
        };
        let (relay_id, family_id) = (descriptor.relay_id, descriptor.family_id);
        if family_id == [0; 32] || expelled.contains(&relay_id) {
            continue;
        }

        let pending_since = admission.get(&relay_id).map_or(u64::MAX, |held| held.epoch);
        let rank = (
            !is_own(relay),
            !published.contains(&(relay_id, family_id)),
            pending_since,
            line,
        );
        let held = first.entry(family_id).or_insert((rank, relay.operator_id));
        if rank < held.0 {
            *held = (rank, relay.operator_id);
        }
    }

    first
        .into_iter()
        .map(|(family_id, (_, operator_id))| (family_id, operator_id))
        .collect()
}

/// The entry of `relay` in the root of `run.epoch`, or none for a relay
/// that this root does not list.
fn entry_for(
    run: &SignRun<'_>,
    relay: &Admitted,
    descriptor: &RelayDescriptor<'_>,
    own: bool,
    class_state: &mut ClassState,
) -> Result<Option<Vec<u8>>, &'static str> {
    let relay_id = descriptor.relay_id;

    // REL-148: the root lists the relay, and each client ignores its entry.
    if descriptor.valid_after > run.epoch {
        eprintln!(
            "{}: the descriptor starts at the later epoch {}, and no client takes the relay \
             before it; check the clock of the relay",
            relay.file, descriptor.valid_after
        );
    }

    // An outside ingress relay gets its flag after 14 days. The signer
    // checks its offer now, thus the fault does not wait 14 days.
    if relay.place == Place::Ingress && descriptor.roles & roles::INGRESS_OFFERED == 0 {
        return Err("an ingress relay offers no ingress role");
    }

    let first = run.admission_held.get(&relay_id);
    let (class, stage) = if own {
        // REL-206: the class that the results verify, at or below the
        // class that the operator declares.
        let class = match run.results {
            Some(results) => {
                // REL-223: a measurer that stops leaves each relay with no
                // recent test. The drop thus needs another relay that a
                // recent test verified and that keeps this place.
                let lapsed = run.tested_places.contains(&relay.place)
                    && has_lapsed(&relay_id, results, class_state, run.epoch);
                if lapsed {
                    println!(
                        "relay {} has no passed class test inside MEASURE_STALE, \
                         and it is listed at C0",
                        hex::write(&relay_id)
                    );
                }
                listed_class(
                    &relay_id,
                    relay.class,
                    results,
                    class_state,
                    run.epoch,
                    lapsed,
                )
            }
            None => Some(relay.class),
        };
        let Some(class) = class else {
            println!(
                "relay {} failed the class test of C0 and is not listed",
                hex::write(&relay_id)
            );
            return Ok(None);
        };
        (class, stage_of(own, relay.place, first, run.epoch))
    } else {
        // REL-210: the claim of another operator is no test. REL-129: the
        // descriptor bounds the class too.
        let declared = relay.class.min(descriptor.capacity_class);
        let results = run.results.unwrap_or_default();
        match tested_listing(&relay_id, declared, results, class_state, run.epoch) {
            Some(class) => (class, stage_of(own, relay.place, first, run.epoch)),
            None => {
                // The pending entry gives the relay its place to start, and
                // the measurer reaches it there. Out of the root, it would
                // never get the test that places it. No circuit crosses a
                // pending relay (REL-158).
                println!(
                    "relay {} of another operator has no passed class test of C0, \
                     and it stays pending",
                    hex::write(&relay_id)
                );
                let pending = Stage {
                    admission: Admission::Pending,
                    is_ingress: false,
                };
                (0, pending)
            }
        }
    };

    let listing = Listing {
        descriptor: &relay.descriptor,
        operator_id: relay.operator_id,
        class,
        is_ingress: stage.is_ingress,
    };

    let entry = entry_of(&listing, stage.admission)
        .map_err(|_| "a descriptor does not verify, or its class is above the declared one")?;

    let read = RelayEntry::parse(&entry).map_err(|_| "an entry does not verify")?;
    if run.expelled.contains(&relay_id) {
        println!("relay {} expelled", hex::write(&relay_id));
        return Ok(None);
    }

    if stage.is_ingress && !read.ingress() {
        // §10.6.1: an ingress relay that a class test took below C1
        // keeps its listing and loses the flag.
        if own && class >= relay.class {
            return Err("an ingress relay is below class 1");
        }
        let cause = if own {
            "is below class 1 after its class tests"
        } else {
            "of another operator has no tested class of C1"
        };
        println!(
            "relay {} {cause}, and it is no ingress relay",
            hex::write(&relay_id)
        );
    }

    if own && relay.place == Place::Exit && read.layer() != 3 {
        return Err("an exit relay offers no queue role and no chain role");
    }

    if !own && relay.place == Place::Ingress && !stage.is_ingress {
        println!(
            "relay {} of another operator waits for the ingress flag (§10.7.1)",
            hex::write(&relay_id)
        );
    }

    // ATT-088: the floor of the chunk store applies from the first
    // directory that is not provisional (Part 3 `NET-340` to `NET-345`).
    // This signer signs a provisional directory alone (`REL-198`).
    // It thus holds no check of the floor: the one that stood here ran
    // after the refusal of each other key set and refused nothing. An
    // authority that signs under `AUTHORITY_FLOOR` keys or more applies
    // the floor.
    println!(
        "relay {} ingress={} layer={} class={} host={} pending={}",
        hex::write(&relay_id),
        read.ingress(),
        read.layer(),
        read.class,
        read.descriptor.host_str(),
        read.pending(),
    );
    Ok(Some(entry))
}

/// Says why the root leaves out the relay of another operator `relay`.
/// The run goes on, thus one bad line from a request stops no manifest.
fn say_left_out(relay: &Admitted, cause: &str) {
    eprintln!(
        "{}: a relay of another operator is not in this root: {cause}",
        relay.file
    );
}

/// The relay set of `manifest`, as the Sybil detection observes it.
fn observation_of(manifest: &RelayManifest<'_>, epoch: u64) -> Observation {
    let relays = manifest
        .entries
        .iter()
        .filter_map(|proven| RelayEntry::parse(proven.entry).ok())
        .map(|entry| Observed::of(&entry))
        .collect();

    Observation { epoch, relays }
}

/// Runs the Sybil detection of Part 10 §10.7.2 for the root that went out.
/// It adds `observation` to the history file, says each alert on the
/// standard error, and writes the alerts of this root to `alerts_file`.
fn watch_for_sybils(
    history_file: &Path,
    alerts_file: Option<&Path>,
    observation: Observation,
) -> Result<(), &'static str> {
    // A file that does not exist yet holds no observation.
    let bytes = read_if_there(history_file)?.unwrap_or_default();
    let held = String::from_utf8(bytes)
        .ok()
        .and_then(|text| sybil::read_history(&text));

    let mut history = match held {
        Some(history) => history,
        None => {
            // A person can still read the old file, and the detection
            // starts again in this epoch.
            std::fs::rename(history_file, history_file.with_extension("unreadable"))
                .map_err(|_| "the Sybil history does not parse, and the file does not move")?;
            eprintln!(
                "{}: the Sybil history does not parse; a new history starts, \
                 and the old file has the extension .unreadable",
                history_file.display()
            );
            Vec::new()
        }
    };

    sybil::record(&mut history, observation);
    write_whole(
        history_file,
        sybil::history_text(&history).as_bytes(),
        false,
    )?;

    let lines: Vec<String> = sybil::detect(&history)
        .iter()
        .map(sybil::Alert::line)
        .collect();
    for line in &lines {
        eprintln!("{line}");
    }

    if let Some(path) = alerts_file {
        let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
        write_whole(path, text.as_bytes(), false)?;
    }

    Ok(())
}

fn sign(settings: &str, force: bool) -> Result<(), &'static str> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "the clock is before 1970")?
        .as_secs();
    sign_at(settings, force, now)
}

/// As `sign`, at the Unix time `now`.
fn sign_at(settings: &str, force: bool, now: u64) -> Result<(), &'static str> {
    let text = std::fs::read_to_string(settings).map_err(|_| "the settings file does not read")?;
    let mut key_dir = None;
    let mut out = None;
    let mut keychain: Option<PathBuf> = None;
    let mut relays = Vec::new();
    let mut report_queues = Vec::new();
    let mut expelled: Vec<[u8; 32]> = Vec::new();
    let mut removed: Vec<LinkRemoval> = Vec::new();
    let mut results: Option<Vec<ClassResult>> = None;
    let mut class_state_file: Option<PathBuf> = None;
    let mut own_operator: Option<[u8; 32]> = None;
    let mut admission_state_file: Option<PathBuf> = None;
    let mut revoked: Vec<([u8; 16], u64)> = Vec::new();
    let mut sybil_history_file: Option<PathBuf> = None;
    let mut sybil_alerts_file: Option<PathBuf> = None;

    for line in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        match line.split_once('=') {
            Some(("keys", value)) => key_dir = Some(PathBuf::from(value)),
            Some(("out", value)) => out = Some(PathBuf::from(value)),
            Some(("keychain", value)) => keychain = Some(PathBuf::from(value)),
            Some(("relay", value)) => {
                relays.push(read_relay(value, false).ok_or("a relay line does not parse")?);
            }
            Some(("outside_relay", value)) => match read_relay(value, true) {
                Some(relay) => relays.push(relay),
                // One bad line of a request stops no manifest.
                None => {
                    eprintln!("an outside_relay line does not parse, and no root lists it: {value}")
                }
            },
            Some(("verdicts", value)) => {
                let (relays, links) = read_verdicts(&read_held(Path::new(value))?)?;
                expelled.extend(relays);
                removed.extend(links);
            }
            Some(("results", value)) => {
                // A line that the measurer did not end yet parses as none.
                let held = read_held(Path::new(value))?;
                results
                    .get_or_insert_with(Vec::new)
                    .extend(held.lines().filter_map(ClassResult::parse));
            }
            Some(("class_state", value)) => class_state_file = Some(PathBuf::from(value)),
            Some(("own_operator", value)) => own_operator = Some(operator_id_of(value)),
            Some(("admission_state", value)) => admission_state_file = Some(PathBuf::from(value)),
            Some(("sybil_history", value)) => sybil_history_file = Some(PathBuf::from(value)),
            Some(("sybil_alerts", value)) => sybil_alerts_file = Some(PathBuf::from(value)),
            Some(("revoked", value)) => {
                let (id, not_after) = value
                    .split_once(',')
                    .ok_or("a revoked line does not parse")?;
                let id = hex::read_array::<16>(id).ok_or("a revoked line does not parse")?;
                let not_after = not_after
                    .parse()
                    .map_err(|_| "a revoked line does not parse")?;
                revoked.push((id, not_after));
            }
            Some(("report_queue", value)) => {
                let (index, file) = value
                    .split_once(',')
                    .ok_or("a report_queue line does not parse")?;
                let index: u8 = index
                    .parse()
                    .map_err(|_| "a report_queue line does not parse")?;
                report_queues.push((index, file.to_owned()));
            }
            _ => return Err("the settings file does not parse"),
        }
    }

    let key_dir = key_dir.ok_or("the settings file needs a line: keys=<key directory>")?;
    let out = out.ok_or("the settings file needs a line: out=<output directory>")?;
    if sybil_alerts_file.is_some() && sybil_history_file.is_none() {
        return Err("a sybil_alerts line needs a line: sybil_history=<file of the relay sets>");
    }

    let (keys, keyset) = read_keys(&key_dir)?;
    let (parsed, _) = DirectoryKeySet::parse(&keyset).map_err(|_| "keyset.bin does not parse")?;

    // REL-200: each relay and each app reaches the key set of the manifest
    // through the chain alone, thus the signer signs under the set that
    // the chain ends at, and under the first set before any rotation. A
    // key directory of no rotation would leave each client with no network.
    let chain = match &keychain {
        Some(path) => read_if_there(path)?,
        None => None,
    };
    let newest = match &chain {
        Some(bytes) => umbra_core::directory::keychain::links(bytes)
            .map_err(|_| "the key chain file does not parse")?
            .last()
            .and_then(|link| DirectoryKeySet::parse(link).ok())
            .map(|(set, used)| (set.keyset_epoch, used)),
        None => None,
    };

    match (&chain, newest) {
        (Some(bytes), Some((_, used))) => {
            let links = umbra_core::directory::keychain::links(bytes)
                .map_err(|_| "the key chain file does not parse")?;
            let last = links.last().and_then(|link| link.get(..used));
            if last != Some(keyset.as_slice()) {
                return Err("the keys are not the newest set of the key chain; run rotate first");
            }
        }
        _ if parsed.keyset_epoch > FIRST_KEYSET_EPOCH => {
            return Err("a key set after the first one needs its key chain: the keychain= line");
        }
        _ => {}
    }

    // REL-198: the signer places the relays of one operator alone.
    let parsed_count = parsed.independent_count;
    let provisional = parsed_count < AUTHORITY_FLOOR;
    if !provisional {
        return Err("the key set is no provisional directory, thus the signer places no relay");
    }

    let epoch = now / EPOCH_SECONDS;

    // REL-106: a revoked measurer stays in the root until the `not_after`
    // of its certificate passed.
    let mut revoked: Vec<[u8; 16]> = revoked
        .into_iter()
        .filter(|(_, not_after)| *not_after >= epoch)
        .map(|(id, _)| id)
        .collect();

    revoked.sort_unstable();
    revoked.dedup();

    if revoked.len() > MEASURER_REVOKE_MAX {
        return Err("the settings revoke more measurers than MEASURER_REVOKE_MAX");
    }

    // REL-001: the step rule needs the class of the last listing.
    let mut class_state = match (&results, &class_state_file) {
        (Some(_), None) => {
            return Err("a results line needs a line: class_state=<file of the listed classes>")
        }
        (_, Some(path)) => read_class_state(&read_held(path)?)
            .ok_or("a line of the class_state file does not parse")?,
        (None, None) => ClassState::new(),
    };

    // §10.5.4: a relay of another operator takes its layer from its first
    // pending root. With no own_operator line, each relay line is of the
    // signer. A name in a request never makes a relay one of its own.
    let is_own = |relay: &Admitted| {
        !relay.outside && own_operator.is_none_or(|own| own == relay.operator_id)
    };
    let mut admission_held = match &admission_state_file {
        Some(path) => read_admission_state(&read_held(path)?)
            .ok_or("a line of the admission_state file does not parse")?,
        None if relays.iter().any(|relay| !is_own(relay)) => return Err(
            "a relay of another operator needs a line: admission_state=<file of the pending roots>",
        ),
        None => AdmissionState::new(),
    };

    // The last root that went out, of this epoch or of an earlier one.
    let held = read_if_there(&out.join("manifest"))?;
    let last_manifest = held
        .as_deref()
        .and_then(|bytes| RelayManifest::parse(bytes).ok());
    if let Some(last) = &last_manifest {
        add_published(&mut admission_held, last);
    }
    let published_families = last_manifest.as_ref().map(families_of).unwrap_or_default();

    // REL-188: the dense-subgraph search over the removed links of their
    // life expels each relay that it peels.
    let live: Vec<LinkRemoval> = removed
        .iter()
        .filter(|removal| in_life(removal, epoch))
        .copied()
        .collect();

    for relay in peel(&live) {
        println!(
            "relay {} expelled by the link-fault search",
            hex::write(&relay)
        );
        expelled.push(relay);
    }

    // REL-183: the manifest carries the removed links after the search,
    // thus the links of a relay that it expelled take no place. Before
    // this, the bound stopped the run before the search took out a relay
    // with many removed links. The signer then signed no manifest until an
    // operator edited the verdicts.
    let (carried, left_out) = live_removals(&removed, &expelled, epoch);
    if left_out > 0 {
        eprintln!(
            "the verdicts hold {left_out} removed links above LINK_REMOVALS_MAX, \
             and the manifest carries the newest of them alone"
        );
    }

    // The relays of the own operator come first, and a fault of one of them
    // stops the run. A fault of a relay of another operator leaves that
    // relay out.
    let mut ordered: Vec<&Admitted> = relays.iter().collect();
    ordered.sort_by_key(|relay| !is_own(relay));

    // REL-223: the places where a recent test verified a relay of the own
    // operator that this root keeps at that place.
    let tested_places: Vec<Place> = relays
        .iter()
        .filter(|relay| is_own(relay))
        .filter_map(|relay| {
            let relay_id = RelayDescriptor::parse(&relay.descriptor).ok()?.relay_id;
            let results = results.as_deref()?;
            let keeps = keeps_tested_place(&relay_id, relay, results, &class_state, epoch);
            (keeps && !expelled.contains(&relay_id)).then_some(relay.place)
        })
        .collect();

    let family_holders = family_holders(
        &ordered,
        is_own,
        own_operator,
        &expelled,
        &published_families,
        &admission_held,
    );

    let run = SignRun {
        epoch,
        results: results.as_deref(),
        admission_held: &admission_held,
        expelled: &expelled,
        tested_places: &tested_places,
    };
    let mut entries = Vec::with_capacity(relays.len());
    let mut seen = Vec::with_capacity(relays.len());
    let mut outside = Vec::new();
    let mut outside_listed = Vec::new();
    for relay in ordered {
        let own = is_own(relay);
        let descriptor = match descriptor_of(relay, own_operator, &seen) {
            Ok(descriptor) => descriptor,
            Err(cause) if own => return Err(cause),
            Err(cause) => {
                say_left_out(relay, cause);
                continue;
            }
        };

        let relay_id = descriptor.relay_id;
        seen.push(relay_id);
        if !own {
            outside.push(relay_id);
        }

        // REL-235: the operator that the directory listed first with a
        // family keeps it. A relay of the own operator always stays.
        let holder = family_holders.get(&descriptor.family_id);
        if !own && holder.is_some_and(|operator_id| *operator_id != relay.operator_id) {
            say_left_out(relay, "it holds the family_id of another operator");
            continue;
        }

        let entry = match entry_for(&run, relay, &descriptor, own, &mut class_state) {
            Ok(Some(entry)) => entry,
            Ok(None) => continue,
            Err(cause) if own => return Err(cause),
            Err(cause) => {
                say_left_out(relay, cause);
                continue;
            }
        };

        entries.push(entry);
        if !own {
            outside_listed.push(relay_id);
        }
    }

    let signers: Vec<u8> = (0u8..).take(AUTHORITY_COUNT).collect();
    let manifest = sign_manifest_revoking(
        &keys,
        &keyset,
        &signers,
        epoch,
        entries,
        &BlocList::v1(),
        &revoked,
        &mut OsRng,
    )
    .map_err(|_| "the manifest does not build")?;

    // REL-167: the report queue of each authority that wrote one.
    let mut signed_queues = Vec::new();
    for (index, file) in &report_queues {
        let Ok(held) = std::fs::read(file) else {
            continue;
        };

        let (address, report_pk) = held
            .split_at_checked(QUEUE_ADDRESS_LEN)
            .ok_or("a report queue file does not parse")?;

        let queue = ReportQueue {
            authority_index: *index,
            epoch,
            address: address
                .try_into()
                .map_err(|_| "a report queue file does not parse")?,
            report_pk: report_pk
                .try_into()
                .map_err(|_| "a report queue file does not parse")?,
        };

        let key = keys
            .get(usize::from(*index))
            .ok_or("no authority of that index")?;

        signed_queues.push(
            queue
                .sign(key, &mut OsRng)
                .map_err(|_| "a report queue does not sign")?,
        );
    }

    // REL-183: each removed link of its life, under each key.
    let removal_signers: Vec<(u8, &SigningKey)> = (0u8..).zip(keys.iter()).collect();
    let mut signed_removals = Vec::new();
    for removal in &carried {
        signed_removals.push(
            removal
                .sign(&removal_signers, &mut OsRng)
                .map_err(|_| "a link removal does not sign")?,
        );
    }

    let manifest = if signed_queues.is_empty() && signed_removals.is_empty() {
        manifest
    } else {
        let mut parsed =
            RelayManifest::parse(&manifest).map_err(|_| "the manifest does not parse")?;
        parsed.queues = signed_queues.iter().map(Vec::as_slice).collect();
        parsed.removals = signed_removals.iter().map(Vec::as_slice).collect();
        parsed.encode().map_err(|_| "the manifest does not build")?
    };

    // The signer verifies its own manifest as each relay and each client
    // does, thus a fault of one entry stops here and not at the network.
    let (keyset_parsed, _) =
        DirectoryKeySet::parse(&keyset).map_err(|_| "keyset.bin does not parse")?;
    let mut consensus =
        Consensus::new(keyset_parsed, 0).map_err(|_| "the key set gives no consensus")?;
    let parsed = RelayManifest::parse(&manifest).map_err(|_| "the manifest does not parse")?;
    let set = RelaySet::accept(&mut consensus, &parsed, &BlocList::v1(), now)
        .map_err(|_| "the manifest does not verify; check the clock of each relay")?;
    // REL-060: the seed covers the signatures of the root, thus no operator
    // knows it when it submits its descriptor.
    let seed = layer_seed(parsed.root);

    // REL-147: each client and each relay takes a whole set alone.
    if !set.is_whole {
        return Err("the manifest holds a part of the relay set");
    }

    // REL-142: no manifest goes out under a count at the floor over a relay
    // set with an ingress relay that has no chain.
    let candidates: Vec<Candidate> = set.relays.iter().map(|relay| relay.candidate).collect();
    if !count_stands(parsed_count, &candidates) {
        return Err(
            "the relay set holds an ingress relay with no chain of three operators, \
             two blocs and three networks, thus independent_count stays below \
             AUTHORITY_FLOOR (REL-142)",
        );
    }

    // REL-160: an epoch takes one root. A second run inside the epoch leaves
    // the first root in its place, with or without a changed relay set.
    match published(held.as_deref(), &manifest) {
        Published::Same if !force => {
            println!("epoch={epoch} kept=same the root of this epoch is published already");
            return Ok(());
        }
        Published::Other if !force => {
            println!(
                "epoch={epoch} kept=other this epoch has a root of other settings already; \
                 the next epoch signs these, and sign --force signs them now"
            );
            return Ok(());
        }
        _ => {}
    }

    std::fs::create_dir_all(&out).map_err(|_| "the output directory does not open")?;
    write_whole(&out.join("manifest"), &manifest, false)?;
    write_whole(&out.join("keyset.bin"), &keyset, false)?;

    // REL-199: the chain of each rotation, beside the manifest.
    if let Some(chain) = keychain.as_ref().and_then(|path| std::fs::read(path).ok()) {
        write_whole(&out.join("keychain"), &chain, false)?;
    }

    // The state follows the manifest that went out: a run that kept the
    // root of its epoch moved no class.
    if let Some(path) = &class_state_file {
        write_whole(path, class_state_text(&class_state).as_bytes(), false)?;
    }

    // REL-156: a kept root never went out, thus it is no first pending root.
    if let Some(path) = &admission_state_file {
        let admission_next =
            next_admission_state(&admission_held, &outside, &outside_listed, seed, epoch);
        write_whole(
            path,
            admission_state_text(&admission_next).as_bytes(),
            false,
        )?;
    }

    // §10.7.2: the history holds published relay sets alone, as the two
    // state files do. The root is out, thus a fault here stops nothing.
    if let Some(path) = &sybil_history_file {
        let observation = observation_of(&parsed, epoch);
        if let Err(cause) = watch_for_sybils(path, sybil_alerts_file.as_deref(), observation) {
            eprintln!("the Sybil detection did not run: {cause}");
        }
    }

    println!(
        "epoch={epoch} relays={} manifest={} bytes report_queues={} removed_links={}",
        relays.len(),
        manifest.len(),
        signed_queues.len(),
        signed_removals.len()
    );
    Ok(())
}

/// The stack of the thread that signs. An ML-DSA-65 signature needs more
/// than the 1 MiB that the main thread of Windows has.
const STACK_BYTES: usize = 16 << 20;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let work: Box<dyn FnOnce() -> Result<(), &'static str> + Send> = match arguments.as_slice() {
        [command, dir] if command == "keygen" => {
            let dir = PathBuf::from(dir);
            Box::new(move || keygen(&dir, FIRST_KEYSET_EPOCH))
        }
        [command, dir, epoch] if command == "keygen" => {
            let dir = PathBuf::from(dir);
            let Ok(epoch) = epoch.parse::<u64>() else {
                eprintln!("the keyset epoch is a number");
                return ExitCode::from(2);
            };
            Box::new(move || keygen(&dir, epoch))
        }
        [command, old, new, chain] if command == "rotate" => {
            let (old, new, chain) = (PathBuf::from(old), PathBuf::from(new), PathBuf::from(chain));
            Box::new(move || rotate(&old, &new, &chain, None))
        }
        [command, old, new, chain, manifest] if command == "rotate" => {
            let (old, new, chain) = (PathBuf::from(old), PathBuf::from(new), PathBuf::from(chain));
            let manifest = PathBuf::from(manifest);
            Box::new(move || rotate(&old, &new, &chain, Some(&manifest)))
        }
        [command, settings] if command == "sign" => {
            let settings = settings.clone();
            Box::new(move || sign(&settings, false))
        }
        [command, force, settings] if command == "sign" && force == "--force" => {
            let settings = settings.clone();
            Box::new(move || sign(&settings, true))
        }
        [command, dir, key, out, rest @ ..] if command == "measurer-cert" && rest.len() <= 1 => {
            let lifetime = match rest.first().map(|epochs| epochs.parse::<u64>()) {
                None => CERT_EPOCHS,
                Some(Ok(epochs)) => epochs,
                Some(Err(_)) => {
                    eprintln!("the life of a certificate is a count of epochs");
                    return ExitCode::from(2);
                }
            };
            let (dir, key, out) = (PathBuf::from(dir), PathBuf::from(key), PathBuf::from(out));
            Box::new(move || measurer_cert(&dir, &key, &out, lifetime))
        }
        _ => {
            eprintln!(
                "usage: umbra-signer keygen <key directory> [<keyset epoch>]\n       \
                 umbra-signer rotate <old key directory> <new key directory> <key chain file> \
                 [<manifest file>]\n       \
                 umbra-signer sign [--force] <settings file>\n       \
                 umbra-signer measurer-cert <key directory> <measurer key file> \
                 <certificate file> [<epochs>]"
            );
            return ExitCode::from(2);
        }
    };

    let done = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(work)
        .ok()
        .and_then(|thread| thread.join().ok());

    match done {
        Some(Ok(())) => ExitCode::SUCCESS,
        Some(Err(cause)) => {
            eprintln!("{cause}");
            ExitCode::from(1)
        }
        None => {
            eprintln!("the signing thread stopped");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use umbra_core::directory::{authority::sign_manifest_under, layer::layer};

    fn keys(tag: u8) -> Vec<SigningKey> {
        (0u8..)
            .take(AUTHORITY_COUNT)
            .map(|index| SigningKey::from_seed(Secret::new([tag.wrapping_add(index); 32])))
            .collect()
    }

    /// The signed descriptor of the relay `seed`, in a family of its own.
    fn descriptor(seed: u8, relay_roles: u8, chunk_store_gib: u32) -> Vec<u8> {
        descriptor_in(seed, relay_roles, chunk_store_gib, [seed; 32])
    }

    /// The signed descriptor of the relay `seed` in the family `family_id`.
    fn descriptor_in(
        seed: u8,
        relay_roles: u8,
        chunk_store_gib: u32,
        family_id: [u8; 32],
    ) -> Vec<u8> {
        let mut host = [0u8; umbra_core::directory::descriptor::HOST_LEN];
        host[..9].copy_from_slice(b"localhost");

        RelayDescriptor {
            relay_id: [0; 32],
            identity_pk: &[],
            ntor_pk: [seed; 32],
            addr_v4: [127, seed, 0, 1],
            addr_v6: [0; 16],
            port: 443,
            host,
            asn: u32::from(seed),
            jurisdiction: *b"US",
            family_id,
            capacity_class: 1,
            roles: relay_roles,
            chunk_store_gib,
            valid_after: 0,
            sig: &[],
        }
        .sign(&SigningKey::from_seed(Secret::new([seed; 32])), &mut OsRng)
        .unwrap()
    }

    /// The entry of the exit relay `seed`, under a fresh descriptor.
    fn entry(seed: u8) -> Vec<u8> {
        let descriptor = descriptor(seed, roles::QUEUE | roles::CHAIN, 0);
        let listing = Listing {
            descriptor: &descriptor,
            operator_id: [1; 32],
            class: 1,
            is_ingress: false,
        };
        entry_of(&listing, Admission::Fixed { layer: 3 }).unwrap()
    }

    /// A manifest of `epoch` under `keys` over `entries`.
    fn manifest(keys: &[SigningKey], epoch: u64, entries: &[Vec<u8>]) -> Vec<u8> {
        let keyset = keyset_bytes_with(keys, FIRST_KEYSET_EPOCH, INDEPENDENT_COUNT).unwrap();
        let signers: Vec<u8> = (0u8..).take(AUTHORITY_COUNT).collect();
        sign_manifest_under(
            keys,
            &keyset,
            &signers,
            epoch,
            entries.to_vec(),
            &BlocList::v1(),
            &mut OsRng,
        )
        .unwrap()
    }

    fn on_a_signing_stack(work: impl FnOnce() + Send + 'static) {
        std::thread::Builder::new()
            .stack_size(STACK_BYTES)
            .spawn(work)
            .unwrap()
            .join()
            .unwrap();
    }

    /// A fresh directory with the keys of a signer in `keys`.
    fn signer_home() -> PathBuf {
        let mut tag = [0u8; 8];
        OsRng.try_fill_bytes(&mut tag).unwrap();
        let home = std::env::temp_dir().join(format!("umbra-signer-test-{}", hex::write(&tag)));
        std::fs::create_dir_all(&home).unwrap();
        keygen(&home.join("keys"), FIRST_KEYSET_EPOCH).unwrap();
        home
    }

    /// Writes the descriptor of the relay `seed` into `home`, and gives its
    /// `relay` line and its `relay_id`.
    fn relay_line(
        home: &Path,
        seed: u8,
        relay_roles: u8,
        operator: &str,
        place: &str,
    ) -> (String, [u8; 32]) {
        let bytes = descriptor(seed, relay_roles, 0);
        let file = home.join(format!("relay-{seed}.desc"));
        std::fs::write(&file, &bytes).unwrap();

        let relay_id = RelayDescriptor::parse(&bytes).unwrap().relay_id;
        let line = format!("relay={},{operator},1,{place}", file.display());
        (line, relay_id)
    }

    /// The line of an outside relay, from the `relay` line `line`.
    fn outside(line: &str) -> String {
        format!("outside_{line}")
    }

    /// Writes the class tests of the measurer into `home`: a pass of each
    /// relay of `passes` at its class, in the epoch before `epoch`.
    fn write_results(home: &Path, passes: &[([u8; 32], u8)], epoch: u64) {
        let text: String = passes
            .iter()
            .map(|(relay_id, class)| {
                let result = ClassResult {
                    relay_id: *relay_id,
                    class: *class,
                    passed: true,
                    epoch: epoch - 1,
                };
                format!("{}\n", result.line())
            })
            .collect();
        std::fs::write(home.join("results"), text).unwrap();
    }

    /// Adds one class test of the relay `relay_id` to the results in `home`.
    fn add_result(home: &Path, relay_id: [u8; 32], class: u8, passed: bool, epoch: u64) {
        let result = ClassResult {
            relay_id,
            class,
            passed,
            epoch,
        };
        let mut text = std::fs::read_to_string(home.join("results")).unwrap();
        text.push_str(&result.line());
        text.push('\n');
        std::fs::write(home.join("results"), text).unwrap();
    }

    /// Writes the settings of the signer in `home`, of the operator `home`,
    /// with the relay lines `relays`, and gives the path of the file.
    fn write_settings(home: &Path, relays: &[&str]) -> String {
        let mut text = format!(
            "keys={}\nout={}\nown_operator=home\nadmission_state={}\nresults={}\n\
             class_state={}\n",
            home.join("keys").display(),
            home.join("out").display(),
            home.join("admission_state").display(),
            home.join("results").display(),
            home.join("class_state").display(),
        );
        for line in relays {
            text.push_str(line);
            text.push('\n');
        }

        let path = home.join("sign.conf");
        std::fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_owned()
    }

    /// The Unix time of a run inside `epoch`.
    fn at(epoch: u64) -> u64 {
        epoch * EPOCH_SECONDS + 60
    }

    /// How the published manifest lists one relay.
    #[derive(Debug, PartialEq, Eq)]
    struct Listed {
        ingress: bool,
        layer: u8,
        pending: bool,
    }

    /// Each relay of the manifest that the signer in `home` published, and
    /// the layer seed of that manifest.
    fn published_in(home: &Path) -> (std::collections::BTreeMap<[u8; 32], Listed>, [u8; 32]) {
        let bytes = std::fs::read(home.join("out").join("manifest")).unwrap();
        let manifest = RelayManifest::parse(&bytes).unwrap();
        let seed = layer_seed(manifest.root);

        let listed = manifest
            .entries
            .iter()
            .map(|proven| {
                let entry = RelayEntry::parse(proven.entry).unwrap();
                let listed = Listed {
                    ingress: entry.ingress(),
                    layer: entry.layer(),
                    pending: entry.pending(),
                };
                (entry.descriptor.relay_id, listed)
            })
            .collect();
        (listed, seed)
    }

    /// The `root` field of the manifest that the signer in `home` published.
    fn tree_root_in(home: &Path) -> [u8; 32] {
        let bytes = std::fs::read(home.join("out").join("manifest")).unwrap();
        let manifest = RelayManifest::parse(&bytes).unwrap();
        DirectoryRoot::parse(manifest.root).unwrap().root
    }

    fn admission_state_in(home: &Path) -> AdmissionState {
        read_admission_state(
            &std::fs::read_to_string(home.join("admission_state")).unwrap_or_default(),
        )
        .unwrap()
    }

    /// Writes the descriptor of the chain relay `seed` in the family
    /// `family_id` into `home`, in the place of an earlier one.
    fn write_family(home: &Path, seed: u8, family_id: [u8; 32]) {
        let bytes = descriptor_in(seed, roles::QUEUE | roles::CHAIN, 0, family_id);
        std::fs::write(home.join(format!("relay-{seed}.desc")), bytes).unwrap();
    }

    #[test]
    fn a_relay_that_copies_the_family_of_another_operator_is_in_no_root() {
        on_a_signing_stack(|| {
            let home = signer_home();
            let chain_roles = roles::QUEUE | roles::CHAIN;
            let (own_line, own_id) = relay_line(&home, 1, chain_roles, "home", "exit");
            let (early_line, early_id) = relay_line(&home, 2, chain_roles, "mallory", "middle");
            let (bob_line, bob_id) = relay_line(&home, 3, chain_roles, "bob", "middle");
            let (second_line, second_id) = relay_line(&home, 4, chain_roles, "bob", "middle");
            let (late_line, late_id) = relay_line(&home, 5, chain_roles, "carol", "middle");
            write_results(&home, &[], 500_000);
            let ids_at = |lines: &[&str], epoch| {
                let settings = write_settings(&home, lines);
                sign_at(&settings, false, at(epoch)).unwrap();
                let listed: Vec<[u8; 32]> = published_in(&home).0.into_keys().collect();
                listed
            };
            let sorted = |mut ids: Vec<[u8; 32]>| {
                ids.sort_unstable();
                ids
            };

            // Two relays of one operator share a family. A later relay that
            // copies it stays out, and so does a copy of the own family.
            let (early, bob) = (outside(&early_line), outside(&bob_line));
            let (second, late) = (outside(&second_line), outside(&late_line));
            write_family(&home, 4, [3; 32]);
            write_family(&home, 5, [3; 32]);
            let lines = [&*own_line, &*early, &*bob, &*second, &*late];
            let kept = sorted(vec![own_id, early_id, bob_id, second_id]);
            assert_eq!(ids_at(&lines, 500_000), kept);
            write_family(&home, 5, [1; 32]);
            assert_eq!(ids_at(&lines, 500_001), kept);

            // REL-209: zero bytes are no family.
            write_family(&home, 1, [0; 32]);
            write_family(&home, 5, [0; 32]);
            let each = sorted(vec![own_id, early_id, bob_id, second_id, late_id]);
            assert_eq!(ids_at(&lines, 500_002), each);

            // A relay with an earlier line and an earlier first pending root
            // copies the family later. The last root lists the value under
            // the other operator, which keeps it.
            write_family(&home, 2, [3; 32]);
            let without_early = sorted(vec![own_id, bob_id, second_id, late_id]);
            assert_eq!(ids_at(&lines, 500_003), without_early);
            assert_eq!(ids_at(&lines, 500_004), without_early);

            // The relay with its own family comes back, and it kept its
            // first pending root.
            write_family(&home, 2, [2; 32]);
            assert_eq!(ids_at(&lines, 500_005), each);
            let first = admission_state_in(&home).get(&early_id).copied().unwrap();
            assert_eq!(first.epoch, 500_000);

            std::fs::remove_dir_all(&home).unwrap();
        });
    }

    #[test]
    fn a_state_file_that_does_not_read_stops_the_run() {
        on_a_signing_stack(|| {
            let home = signer_home();
            let chain_roles = roles::QUEUE | roles::CHAIN;
            let (own_line, own_id) = relay_line(&home, 1, chain_roles, "home", "exit");
            let (other_line, other_id) = relay_line(&home, 2, chain_roles, "alice", "middle");
            let verdicts = home.join("verdicts");
            let verdict_line = format!("verdicts={}", verdicts.display());
            let settings =
                write_settings(&home, &[&own_line, &outside(&other_line), &verdict_line]);
            let first = 500_000;

            // No file of the verdicts and no state file is there yet.
            sign_at(&settings, false, at(first)).unwrap();
            assert!(published_in(&home).0.contains_key(&other_id));
            let state = admission_state_in(&home);

            // An unfinished last line of the authority tool stops nothing.
            let expel = format!("expel {}\n", hex::write(&other_id));
            std::fs::write(&verdicts, format!("{expel}expel 0a1b")).unwrap();
            sign_at(&settings, false, at(first + 1)).unwrap();
            assert!(!published_in(&home).0.contains_key(&other_id));

            // A file that does not read, a file that is no text, and a whole
            // line that does not parse each stop the run. Before this, the
            // root listed the expelled relay again.
            for name in ["verdicts", "results", "class_state", "admission_state"] {
                let path = home.join(name);
                let good = std::fs::read(&path).ok();
                let _ = std::fs::remove_file(&path);

                std::fs::create_dir(&path).unwrap();
                assert!(sign_at(&settings, false, at(first + 2)).is_err(), "{name}");
                std::fs::remove_dir(&path).unwrap();

                std::fs::write(&path, [0xff, b'\n']).unwrap();
                assert!(sign_at(&settings, false, at(first + 2)).is_err(), "{name}");

                if name != "results" {
                    std::fs::write(&path, "expel 0a1b\n").unwrap();
                    assert!(sign_at(&settings, false, at(first + 2)).is_err(), "{name}");
                }

                std::fs::remove_file(&path).unwrap();
                if let Some(good) = good {
                    std::fs::write(&path, good).unwrap();
                }
            }

            assert_eq!(admission_state_in(&home), state);
            sign_at(&settings, false, at(first + 2)).unwrap();
            let (listed, _) = published_in(&home);
            assert!(listed.contains_key(&own_id) && !listed.contains_key(&other_id));

            std::fs::remove_dir_all(&home).unwrap();
        });
    }

    #[test]
    fn a_stop_before_the_admission_state_keeps_the_first_pending_root() {
        on_a_signing_stack(|| {
            let home = signer_home();
            let chain_roles = roles::QUEUE | roles::CHAIN;
            let (own_line, _) = relay_line(&home, 1, chain_roles, "home", "exit");
            let (other_line, other_id) = relay_line(&home, 2, chain_roles, "alice", "middle");
            let settings = write_settings(&home, &[&own_line, &outside(&other_line)]);
            let first = 500_000;
            write_results(&home, &[], first);

            sign_at(&settings, false, at(first)).unwrap();
            let state = admission_state_in(&home);
            assert!(state.contains_key(&other_id));

            // The run stopped after the manifest and before this file.
            std::fs::remove_file(home.join("admission_state")).unwrap();
            sign_at(&settings, false, at(first) + 60).unwrap();
            sign_at(&settings, false, at(first + 1)).unwrap();
            assert_eq!(admission_state_in(&home), state);

            std::fs::remove_dir_all(&home).unwrap();
        });
    }

    #[test]
    fn a_line_of_the_verdicts_parses_or_stops_the_run() {
        let (one, other) = (hex::write(&[1; 32]), hex::write(&[2; 32]));

        // The line of a link with no epoch is of an earlier authority tool.
        let text = format!(
            "held {one},{other},{one}\nexpel {one}\n\nlink {one} {other} 7\nlink {one} {other}\n"
        );
        let removal = LinkRemoval::of(7, [1; 32], [2; 32]);
        assert_eq!(read_verdicts(&text), Ok((vec![[1; 32]], vec![removal])));

        // Two lines that ran together hold a verdict.
        assert!(read_verdicts(&format!("expel 0aexpel {one}\n")).is_err());
        assert!(read_verdicts(&format!("link {one} {other} x\n")).is_err());
        assert_eq!(read_verdicts("exp"), Ok((Vec::new(), Vec::new())));
    }

    #[test]
    fn a_history_that_does_not_parse_stops_no_manifest() {
        on_a_signing_stack(|| {
            let home = signer_home();
            let chain_roles = roles::QUEUE | roles::CHAIN;
            let (own_line, own_id) = relay_line(&home, 1, chain_roles, "home", "exit");
            let (history_file, alerts_file) = (home.join("sybil_history"), home.join("alerts"));
            let history_line = format!("sybil_history={}", history_file.display());
            let alerts_line = format!("sybil_alerts={}", alerts_file.display());
            let settings = write_settings(&home, &[&own_line, &history_line, &alerts_line]);
            let first = 500_000;
            write_results(&home, &[], first);
            let history_in =
                || sybil::read_history(&std::fs::read_to_string(&history_file).unwrap()).unwrap();

            std::fs::write(&history_file, "epoch 7\nno relay line\n").unwrap();
            std::fs::write(&alerts_file, "an alert of an earlier root\n").unwrap();
            sign_at(&settings, false, at(first)).unwrap();

            // The root is out, the old file stays for a person, and a new
            // history holds the relay set of this root.
            assert!(published_in(&home).0.contains_key(&own_id));
            let set_aside = std::fs::read_to_string(home.join("sybil_history.unreadable"));
            assert_eq!(set_aside.unwrap(), "epoch 7\nno relay line\n");
            let history = history_in();
            let [observation] = history.as_slice() else {
                unreachable!("the history holds {} observations", history.len());
            };
            assert_eq!(observation.epoch, first);
            let ids: Vec<[u8; 32]> = observation.relays.iter().map(|r| r.relay_id).collect();
            assert_eq!(ids, [own_id]);
            assert_eq!(std::fs::read_to_string(&alerts_file).unwrap(), "");

            // A run that keeps the root of its epoch adds no observation.
            sign_at(&settings, false, at(first) + 60).unwrap();
            assert_eq!(history_in().len(), 1);

            // The next root adds one.
            sign_at(&settings, false, at(first + 1)).unwrap();
            assert_eq!(history_in().len(), 2);

            // A history file that takes no bytes stops no manifest either.
            std::fs::remove_file(&history_file).unwrap();
            std::fs::create_dir(&history_file).unwrap();
            sign_at(&settings, false, at(first + 2)).unwrap();
            let bytes = std::fs::read(home.join("out").join("manifest")).unwrap();
            let manifest = RelayManifest::parse(&bytes).unwrap();
            assert_eq!(
                DirectoryRoot::parse(manifest.root).unwrap().epoch,
                first + 2
            );

            // An alerts file needs a history.
            let alone = write_settings(&home, &[&own_line, &alerts_line]);
            let refused = sign_at(&alone, false, at(first + 3));
            assert!(refused.unwrap_err().contains("sybil_history"));
        });
    }

    #[test]
    fn a_relay_of_another_operator_waits_in_its_pending_root() {
        on_a_signing_stack(|| {
            let home = signer_home();
            let chain_roles = roles::QUEUE | roles::CHAIN;
            let (own_line, own_id) = relay_line(&home, 1, chain_roles, "home", "exit");
            // The place of an outside relay sets no layer.
            let (other_line, other_id) = relay_line(&home, 2, chain_roles, "alice", "exit");
            let settings = write_settings(&home, &[&own_line, &other_line]);
            let first = 500_000;
            write_results(&home, &[], first);

            // REL-198: the own relay is placed at once. REL-156: the first
            // root lists the outside relay as pending before any test, thus
            // the relay can start and the measurer can reach it.
            sign_at(&settings, false, at(first)).unwrap();
            let (listed, pending_root) = published_in(&home);

            // REL-060: the seed covers the signatures. The `root` field
            // covers the entries alone, and the operator computes it.
            assert_ne!(pending_root, tree_root_in(&home));
            let placed_own = Listed {
                ingress: false,
                layer: 3,
                pending: false,
            };
            assert_eq!(listed.get(&own_id), Some(&placed_own));
            assert!(listed.get(&other_id).unwrap().pending);
            assert_eq!(listed.get(&other_id).unwrap().layer, 2);

            let first_root = PendingRoot {
                root: pending_root,
                epoch: first,
            };
            let state = admission_state_in(&home);
            assert_eq!(state.get(&other_id), Some(&first_root));
            assert!(!state.contains_key(&own_id));

            // §10.7.1: the relay stays pending for 4 days.
            write_results(&home, &[(other_id, 0)], first + 2);
            sign_at(&settings, false, at(first + CHAIN_STAGING_EPOCHS - 1)).unwrap();
            assert!(published_in(&home).0.get(&other_id).unwrap().pending);
            assert_eq!(admission_state_in(&home), state);

            // REL-060: then it takes the layer of the first pending root.
            sign_at(&settings, false, at(first + CHAIN_STAGING_EPOCHS)).unwrap();
            let (listed, _) = published_in(&home);
            let placed_other = Listed {
                ingress: false,
                layer: layer(&pending_root, first, &other_id),
                pending: false,
            };
            assert_eq!(listed.get(&other_id), Some(&placed_other));
            assert_eq!(listed.get(&own_id), Some(&placed_own));
            assert_eq!(admission_state_in(&home), state);

            std::fs::remove_dir_all(&home).unwrap();
        });
    }

    #[test]
    fn an_outside_relay_takes_its_layer_after_a_pass_alone() {
        on_a_signing_stack(|| {
            let home = signer_home();
            let chain_roles = roles::QUEUE | roles::CHAIN;
            let (own_line, _) = relay_line(&home, 1, chain_roles, "home", "exit");
            let (other_line, other_id) = relay_line(&home, 2, chain_roles, "alice", "exit");
            let settings = write_settings(&home, &[&own_line, &outside(&other_line)]);
            let first = 500_000;
            write_results(&home, &[], first);

            sign_at(&settings, false, at(first)).unwrap();
            let (_, pending_root) = published_in(&home);
            let state = admission_state_in(&home);
            assert_eq!(state.get(&other_id).unwrap().root, pending_root);

            // REL-197: the 4 days passed, and no test verified C0 yet.
            sign_at(&settings, false, at(first + CHAIN_STAGING_EPOCHS + 10)).unwrap();
            assert!(published_in(&home).0.get(&other_id).unwrap().pending);

            // The first pass places it under its first pending root.
            let passed = first + CHAIN_STAGING_EPOCHS + 20;
            write_results(&home, &[(other_id, 0)], passed);
            sign_at(&settings, false, at(passed)).unwrap();
            let placed = Listed {
                ingress: false,
                layer: layer(&pending_root, first, &other_id),
                pending: false,
            };
            assert_eq!(published_in(&home).0.get(&other_id), Some(&placed));

            // REL-098: a relay that stops to answer the measurer goes back
            // to pending, thus no circuit crosses it.
            let stale = passed - 1 + MEASURE_STALE;
            sign_at(&settings, false, at(stale)).unwrap();
            assert!(published_in(&home).0.get(&other_id).unwrap().pending);

            // A new pass places it again at the same layer.
            write_results(&home, &[(other_id, 0)], stale + 1);
            sign_at(&settings, false, at(stale + 1)).unwrap();
            assert_eq!(published_in(&home).0.get(&other_id), Some(&placed));
            assert_eq!(admission_state_in(&home), state);

            std::fs::remove_dir_all(&home).unwrap();
        });
    }

    #[test]
    fn an_outside_ingress_relay_gets_its_flag_after_14_days() {
        on_a_signing_stack(|| {
            let home = signer_home();
            let ingress_roles = roles::INGRESS_OFFERED | roles::CHAIN;
            let (own_line, own_id) = relay_line(&home, 1, ingress_roles, "home", "ingress");
            let (other_line, other_id) = relay_line(&home, 2, ingress_roles, "bob", "ingress");
            let settings = write_settings(&home, &[&own_line, &other_line]);
            let first = 500_000;
            write_results(&home, &[], first);

            sign_at(&settings, false, at(first)).unwrap();
            let (listed, _) = published_in(&home);
            assert!(listed.get(&own_id).unwrap().ingress);
            let other = listed.get(&other_id).unwrap();
            assert!(other.pending && !other.ingress);

            // REL-210: the measurer reaches the pending relay, and a test
            // verifies C1. The class starts at C0, and it takes one step
            // after 7 days (REL-001).
            write_results(&home, &[(other_id, 1)], first + 10);
            sign_at(&settings, false, at(first + 10)).unwrap();
            let other = published_in(&home).0.remove(&other_id).unwrap();
            assert!(other.pending && !other.ingress);

            // After 4 days it is a relay of layer 2 in the chain population,
            // and no client takes it at hop 1 (REL-133).
            let chain_relay = Listed {
                ingress: false,
                layer: 2,
                pending: false,
            };
            sign_at(&settings, false, at(first + CHAIN_STAGING_EPOCHS)).unwrap();
            assert_eq!(published_in(&home).0.get(&other_id), Some(&chain_relay));
            sign_at(&settings, false, at(first + INGRESS_STAGING_EPOCHS - 1)).unwrap();
            assert_eq!(published_in(&home).0.get(&other_id), Some(&chain_relay));

            // REL-130: the flag comes at the end of the 14 days.
            sign_at(&settings, false, at(first + INGRESS_STAGING_EPOCHS)).unwrap();
            let ingress = Listed {
                ingress: true,
                layer: 1,
                pending: false,
            };
            assert_eq!(published_in(&home).0.get(&other_id), Some(&ingress));

            std::fs::remove_dir_all(&home).unwrap();
        });
    }

    #[test]
    fn a_kept_root_is_no_pending_root() {
        on_a_signing_stack(|| {
            let home = signer_home();
            let chain_roles = roles::QUEUE | roles::CHAIN;
            let (own_line, _) = relay_line(&home, 1, chain_roles, "home", "exit");
            let (other_line, other_id) = relay_line(&home, 2, chain_roles, "alice", "middle");
            let epoch = 500_000;

            let settings = write_settings(&home, &[&own_line]);
            sign_at(&settings, false, at(epoch)).unwrap();

            // REL-160: the epoch has a root of the old settings, and the
            // signer keeps it. No root listed the new relay as pending.
            let settings = write_settings(&home, &[&own_line, &other_line]);
            sign_at(&settings, false, at(epoch)).unwrap();
            assert!(!published_in(&home).0.contains_key(&other_id));
            assert!(admission_state_in(&home).is_empty());

            // The next epoch publishes the pending root.
            sign_at(&settings, false, at(epoch + 1)).unwrap();
            let (listed, pending_root) = published_in(&home);
            assert!(listed.get(&other_id).unwrap().pending);
            let state = admission_state_in(&home);
            let first_root = PendingRoot {
                root: pending_root,
                epoch: epoch + 1,
            };
            assert_eq!(state.get(&other_id), Some(&first_root));

            // A second run of that epoch keeps its root and the state.
            sign_at(&settings, false, at(epoch + 1)).unwrap();
            assert_eq!(published_in(&home).1, pending_root);
            assert_eq!(admission_state_in(&home), state);

            // An outside relay needs the file of the pending roots.
            let path = home.join("no-state.conf");
            let text = std::fs::read_to_string(&settings).unwrap();
            let without: String = text
                .lines()
                .filter(|line| !line.starts_with("admission_state="))
                .map(|line| format!("{line}\n"))
                .collect();
            std::fs::write(&path, without).unwrap();
            let refused = sign_at(path.to_str().unwrap(), false, at(epoch + 2));
            assert!(refused.unwrap_err().contains("admission_state"));

            std::fs::remove_dir_all(&home).unwrap();
        });
    }

    #[test]
    fn the_staging_takes_4_days_and_14_days() {
        assert_eq!(CHAIN_STAGING_EPOCHS, 96);
        assert_eq!(INGRESS_STAGING_EPOCHS, 336);

        // REL-198: the own relay takes its place at once.
        let own = |place| stage_of(true, place, None, 700);
        let fixed = |layer| Admission::Fixed { layer };
        assert_eq!(own(Place::Exit).admission, fixed(3));
        assert_eq!(own(Place::Middle).admission, fixed(2));
        assert_eq!(own(Place::Ingress).admission, fixed(2));
        assert!(own(Place::Ingress).is_ingress);
        assert!(!own(Place::Exit).is_ingress);

        // An outside relay with no pending root is pending.
        let first = PendingRoot {
            root: [0x5C; 32],
            epoch: 1_000,
        };
        let outside = |place, epoch| stage_of(false, place, Some(&first), epoch);
        assert_eq!(
            stage_of(false, Place::Exit, None, 700).admission,
            Admission::Pending
        );

        let placed = Admission::Placed {
            root: first.root,
            epoch: first.epoch,
        };
        assert_eq!(outside(Place::Exit, 1_095).admission, Admission::Pending);
        assert_eq!(outside(Place::Exit, 1_096).admission, placed);
        // A clock that went back gives no wrap.
        assert_eq!(outside(Place::Exit, 999).admission, Admission::Pending);

        // The ingress flag waits 14 days, and the place ingress alone gets it.
        assert!(!outside(Place::Ingress, 1_335).is_ingress);
        assert_eq!(outside(Place::Ingress, 1_335).admission, placed);
        assert!(outside(Place::Ingress, 1_336).is_ingress);
        assert!(!outside(Place::Middle, 1_336).is_ingress);
    }

    #[test]
    fn a_relay_of_another_operator_takes_no_class_that_no_test_verified() {
        on_a_signing_stack(|| {
            let home = signer_home();
            let chain_roles = roles::QUEUE | roles::CHAIN;
            let ingress_roles = roles::INGRESS_OFFERED | roles::CHAIN;
            let (own_line, own_id) = relay_line(&home, 1, chain_roles, "home", "exit");
            let (untested_line, untested_id) =
                relay_line(&home, 2, ingress_roles, "alice", "ingress");
            let (tested_line, tested_id) = relay_line(&home, 3, ingress_roles, "bob", "ingress");
            let settings = write_settings(
                &home,
                &[&own_line, &outside(&untested_line), &outside(&tested_line)],
            );
            let first = 500_000;

            // The launch measurer tests C0 alone. The claim of C1 is no
            // test, and each relay of another operator is pending at C0.
            write_results(&home, &[(tested_id, 0)], first);
            sign_at(&settings, false, at(first)).unwrap();
            let (listed, _) = published_in(&home);
            assert!(listed.contains_key(&own_id));
            assert!(listed.get(&untested_id).unwrap().pending);
            assert!(listed.get(&tested_id).unwrap().pending);

            // REL-130: after 14 days the entry relay stays a chain relay,
            // because no test verified C1 for it. REL-197: the relay with
            // no passed test stays pending.
            sign_at(&settings, false, at(first + INGRESS_STAGING_EPOCHS)).unwrap();
            let (listed, _) = published_in(&home);
            let chain_relay = Listed {
                ingress: false,
                layer: 2,
                pending: false,
            };
            assert_eq!(listed.get(&tested_id), Some(&chain_relay));
            assert!(listed.get(&untested_id).unwrap().pending);
            let state =
                read_class_state(&std::fs::read_to_string(home.join("class_state")).unwrap())
                    .unwrap();
            assert_eq!(state.get(&tested_id).unwrap().class, 0);
            assert!(!state.contains_key(&untested_id));

            // Each entry carries C0, whatever the claim.
            let bytes = std::fs::read(home.join("out").join("manifest")).unwrap();
            let manifest = RelayManifest::parse(&bytes).unwrap();
            for proven in &manifest.entries {
                let entry = RelayEntry::parse(proven.entry).unwrap();
                if entry.descriptor.relay_id != own_id {
                    assert_eq!(entry.class, 0);
                }
            }

            std::fs::remove_dir_all(&home).unwrap();
        });
    }

    #[test]
    fn one_bad_line_of_another_operator_stops_no_root() {
        on_a_signing_stack(|| {
            let home = signer_home();
            let chain_roles = roles::QUEUE | roles::CHAIN;
            let (own_line, own_id) = relay_line(&home, 1, chain_roles, "home", "exit");
            let (good_line, good_id) = relay_line(&home, 2, chain_roles, "alice", "middle");
            let (named_line, named_id) = relay_line(&home, 3, chain_roles, "home", "exit");
            let (no_offer_line, no_offer_id) =
                relay_line(&home, 4, chain_roles, "carol", "ingress");

            // A request that copies the descriptor of a listed relay.
            let copy_line = own_line.replace(",home,", ",mallory,");
            let missing = format!("relay={},dave,1,middle", home.join("none.desc").display());
            let settings = write_settings(
                &home,
                &[
                    &own_line,
                    &outside(&good_line),
                    &outside(&named_line),
                    &outside(&no_offer_line),
                    &outside(&copy_line),
                    &outside(&missing),
                ],
            );
            let epoch = 500_000;
            let passes = [(own_id, 0), (good_id, 0), (named_id, 0), (no_offer_id, 0)];
            write_results(&home, &passes, epoch);

            sign_at(&settings, false, at(epoch)).unwrap();
            let (listed, _) = published_in(&home);
            let placed_own = Listed {
                ingress: false,
                layer: 3,
                pending: false,
            };
            assert_eq!(listed.get(&own_id), Some(&placed_own));
            assert!(listed.get(&good_id).unwrap().pending);

            // REL-128: a request that names the own operator takes no place
            // of it. Each bad line stays out, and the root goes out.
            assert!(!listed.contains_key(&named_id));
            assert!(!listed.contains_key(&no_offer_id));
            assert_eq!(listed.len(), 2);

            let state = admission_state_in(&home);
            assert!(state.contains_key(&good_id));
            assert!(!state.contains_key(&own_id));

            // A fault of a relay of the own operator stops the run.
            let (bad_own, _) = relay_line(&home, 5, chain_roles, "home", "ingress");
            let settings = write_settings(&home, &[&own_line, &bad_own]);
            let refused = sign_at(&settings, false, at(epoch + 1));
            assert!(refused.unwrap_err().contains("ingress"));

            std::fs::remove_dir_all(&home).unwrap();
        });
    }

    /// The class and the ingress flag of each relay of the manifest that the
    /// signer in `home` published.
    fn classes_in(home: &Path) -> std::collections::BTreeMap<[u8; 32], (u8, bool)> {
        let bytes = std::fs::read(home.join("out").join("manifest")).unwrap();
        let manifest = RelayManifest::parse(&bytes).unwrap();
        manifest
            .entries
            .iter()
            .map(|proven| {
                let entry = RelayEntry::parse(proven.entry).unwrap();
                (entry.descriptor.relay_id, (entry.class, entry.ingress()))
            })
            .collect()
    }

    #[test]
    fn an_own_relay_with_no_recent_pass_drops_to_c0_while_another_of_its_place_has_one() {
        on_a_signing_stack(|| {
            let home = signer_home();
            let ingress_roles = roles::INGRESS_OFFERED | roles::CHAIN;
            let (one_line, one) = relay_line(&home, 1, ingress_roles, "home", "ingress");
            let (two_line, two) = relay_line(&home, 2, ingress_roles, "home", "ingress");
            let settings = write_settings(&home, &[&one_line, &two_line]);
            let first = 500_000;
            let kept = Some(&(1, true));
            let dropped = Some(&(0, false));

            // REL-206: with no test, each relay keeps its declared class.
            write_results(&home, &[], first);
            sign_at(&settings, false, at(first)).unwrap();
            let listed = classes_in(&home);
            assert_eq!((listed.get(&one), listed.get(&two)), (kept, kept));

            // REL-223: the measurer reaches relay one and not relay two.
            // Before this, relay two kept its class and its ingress flag.
            let later = first + MEASURE_STALE;
            write_results(&home, &[(one, 0)], later);
            sign_at(&settings, false, at(later)).unwrap();
            let listed = classes_in(&home);
            assert_eq!((listed.get(&one), listed.get(&two)), (kept, dropped));

            // A measurer that stops moves no class, thus the network keeps
            // its ingress relays. The class of relay two rises again under
            // REL-001.
            let stopped = later + MEASURE_STALE;
            sign_at(&settings, false, at(stopped)).unwrap();
            let listed = classes_in(&home);
            assert_eq!((listed.get(&one), listed.get(&two)), (kept, kept));

            // A new relay keeps its class until the measurer had its time.
            // The rise of relay two starts a new period for it too.
            let (three_line, three) = relay_line(&home, 3, ingress_roles, "home", "ingress");
            let settings = write_settings(&home, &[&one_line, &two_line, &three_line]);
            write_results(&home, &[(one, 0)], stopped + 1);
            sign_at(&settings, false, at(stopped + 1)).unwrap();
            let listed = classes_in(&home);
            assert_eq!(
                (listed.get(&one), listed.get(&two), listed.get(&three)),
                (kept, kept, kept)
            );

            // After the period, each relay that the measurer did not reach
            // drops, and the one that it reached keeps the flag.
            let end = stopped + 1 + MEASURE_STALE;
            write_results(&home, &[(one, 0)], end);
            sign_at(&settings, false, at(end)).unwrap();
            let listed = classes_in(&home);
            assert_eq!(
                (listed.get(&one), listed.get(&two), listed.get(&three)),
                (kept, dropped, dropped)
            );

            std::fs::remove_dir_all(&home).unwrap();
        });
    }

    #[test]
    fn an_own_ingress_relay_keeps_its_flag_while_the_tested_one_has_none() {
        on_a_signing_stack(|| {
            let home = signer_home();
            let ingress_roles = roles::INGRESS_OFFERED | roles::CHAIN;
            let (one_line, one) = relay_line(&home, 1, ingress_roles, "home", "ingress");
            let (two_line, two) = relay_line(&home, 2, ingress_roles, "home", "ingress");
            let settings = write_settings(&home, &[&one_line, &two_line]);
            let first = 500_000;
            let kept = Some(&(1, true));
            let dropped = Some(&(0, false));

            write_results(&home, &[], first);
            sign_at(&settings, false, at(first)).unwrap();

            // REL-223: relay one passes C0 and fails C1, thus it is listed
            // at C0 with no ingress flag. A drop of relay two would leave
            // the root with no ingress relay.
            let later = first + MEASURE_STALE;
            write_results(&home, &[(one, 0)], later);
            add_result(&home, one, 1, false, later - 1);
            sign_at(&settings, false, at(later)).unwrap();
            let listed = classes_in(&home);
            assert_eq!((listed.get(&one), listed.get(&two)), (dropped, kept));

            // A newer pass at C1 gives relay one its flag again, and relay
            // two then drops.
            let again = later + 1;
            add_result(&home, one, 1, true, later);
            sign_at(&settings, false, at(again)).unwrap();
            let listed = classes_in(&home);
            assert_eq!((listed.get(&one), listed.get(&two)), (kept, dropped));

            std::fs::remove_dir_all(&home).unwrap();
        });
    }

    #[test]
    fn a_tested_class_rises_one_step_in_one_week_from_c0() {
        let relay = [7u8; 32];
        let result = |class, passed, epoch| ClassResult {
            relay_id: relay,
            class,
            passed,
            epoch,
        };
        let mut state = ClassState::new();

        // REL-197: no passed test, no listing.
        assert_eq!(tested_listing(&relay, 3, &[], &mut state, 1_000), None);
        assert!(state.is_empty());

        // REL-210, REL-001: the first listing is at C0, and the class rises
        // one step in each 168 epochs to the tested class.
        let mut results = vec![result(2, true, 999)];
        let at = |state: &mut ClassState, results: &[ClassResult], epoch| {
            tested_listing(&relay, 3, results, state, epoch)
        };
        assert_eq!(at(&mut state, &results, 1_000), Some(0));
        assert_eq!(at(&mut state, &results, 1_167), Some(0));
        assert_eq!(at(&mut state, &results, 1_168), Some(1));
        assert_eq!(at(&mut state, &results, 1_335), Some(1));
        assert_eq!(at(&mut state, &results, 1_336), Some(2));
        assert_eq!(at(&mut state, &results, 1_400), Some(2));

        // A pass at C0 alone holds the relay at C0.
        let mut low = ClassState::new();
        let c0 = [result(0, true, 999)];
        assert_eq!(tested_listing(&relay, 3, &c0, &mut low, 1_000), Some(0));
        assert_eq!(tested_listing(&relay, 3, &c0, &mut low, 1_400), Some(0));

        // A listing of an earlier signer at the declared class falls at once.
        let mut earlier: ClassState = [(
            relay,
            Staged {
                class: 3,
                stepped_at: 10,
            },
        )]
        .into_iter()
        .collect();
        assert_eq!(tested_listing(&relay, 3, &c0, &mut earlier, 1_000), Some(0));

        // REL-197: a failed test at C0 leaves no class, and a newer pass
        // gives C0 first again.
        results.push(result(0, false, 1_401));
        assert_eq!(at(&mut state, &results, 1_402), None);
        assert!(state.is_empty());
        results.push(result(2, true, 1_403));
        assert_eq!(at(&mut state, &results, 1_404), Some(0));
        assert_eq!(at(&mut state, &results, 1_572), Some(1));

        // REL-098: with no pass inside MEASURE_STALE, the class is gone,
        // and a later pass starts at C0 again.
        assert_eq!(at(&mut state, &results, 1_403 + MEASURE_STALE), None);
        assert!(state.is_empty());
        results.push(result(2, true, 2_000));
        assert_eq!(at(&mut state, &results, 2_001), Some(0));
    }

    #[test]
    fn two_signatures_of_one_relay_set_give_two_layer_seeds() {
        on_a_signing_stack(|| {
            // REL-060: an operator that knows each entry of its pending
            // root still knows no seed of it.
            let keys = keys(0x50);
            let entries = [entry(1), entry(2)];
            let one = manifest(&keys, 700, &entries);
            let other = manifest(&keys, 700, &entries);
            let root_of = |bytes: &[u8]| {
                let parsed = RelayManifest::parse(bytes).unwrap();
                let root = DirectoryRoot::parse(parsed.root).unwrap().root;
                (root, layer_seed(parsed.root))
            };
            let (one_root, one_seed) = root_of(&one);
            let (other_root, other_seed) = root_of(&other);
            assert_eq!(one_root, other_root);
            assert_ne!(one_seed, other_seed);
        });
    }

    #[test]
    fn a_new_relay_id_starts_its_admission_again() {
        let old_key = [1u8; 32];
        let new_key = [2u8; 32];
        let gone = [3u8; 32];
        let unlisted = [4u8; 32];
        let first = PendingRoot {
            root: [0xA1; 32],
            epoch: 900,
        };
        let held: AdmissionState = [(old_key, first), (gone, first)].into_iter().collect();

        // The relay took a new key, and another relay left the settings.
        let root = [0xB2; 32];
        let next = next_admission_state(&held, &[new_key, unlisted], &[new_key], root, 950);
        let restarted = PendingRoot { root, epoch: 950 };
        assert_eq!(next.get(&new_key), Some(&restarted));
        assert!(!next.contains_key(&old_key));
        assert!(!next.contains_key(&gone));
        // A relay that no root listed has no pending root.
        assert!(!next.contains_key(&unlisted));

        // A held line stays when a later root lists the relay.
        let later = next_admission_state(&next, &[new_key], &[new_key], [0xC3; 32], 951);
        assert_eq!(later, next);

        // The file holds the same state.
        assert_eq!(
            read_admission_state(&admission_state_text(&later)),
            Some(later)
        );
    }

    #[test]
    fn keygen_deletes_no_directory_that_it_did_not_make() {
        on_a_signing_stack(|| {
            let mut tag = [0u8; 8];
            OsRng.try_fill_bytes(&mut tag).unwrap();
            let root = std::env::temp_dir().join(format!("umbra-signer-test-{}", hex::write(&tag)));
            std::fs::create_dir_all(&root).unwrap();

            // A live key directory with the name that an earlier keygen
            // took for its work, and one with a dot in its name.
            let other = root.join("keys.new");
            std::fs::create_dir(&other).unwrap();
            std::fs::write(other.join("authority-0.seed"), b"live").unwrap();
            let dotted = root.join("keys.2026");
            std::fs::create_dir(&dotted).unwrap();
            std::fs::write(dotted.join("authority-0.seed"), b"live").unwrap();

            keygen(&root.join("keys"), FIRST_KEYSET_EPOCH).unwrap();
            assert!(read_keys(&root.join("keys")).is_ok());

            assert_eq!(
                std::fs::read(other.join("authority-0.seed")).unwrap(),
                b"live"
            );

            // A directory that holds a file takes no keys and keeps its file.
            assert!(keygen(&dotted, FIRST_KEYSET_EPOCH).is_err());
            assert!(keygen(&root.join("keys"), FIRST_KEYSET_EPOCH).is_err());

            assert_eq!(
                std::fs::read(dotted.join("authority-0.seed")).unwrap(),
                b"live"
            );

            // No work directory stays behind.
            let left: Vec<_> = std::fs::read_dir(&root)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter(|name| name.contains("keygen"))
                .collect();

            assert!(left.is_empty(), "{left:?}");
            std::fs::remove_dir_all(&root).unwrap();
        });
    }

    #[test]
    fn an_epoch_with_a_published_root_takes_no_second_one() {
        on_a_signing_stack(|| {
            let first_keys = keys(0x40);
            let two = [entry(1), entry(2)];
            let first = manifest(&first_keys, 700, &two);

            // REL-160: the first run of a directory, and a damaged file.
            assert_eq!(published(None, &first), Published::Nothing);
            assert_eq!(published(Some(&[0x01, 0x02]), &first), Published::Nothing);

            // The same settings sign other bytes under the same digest.
            let again = manifest(&first_keys, 700, &two);
            assert_ne!(first, again);
            assert_eq!(published(Some(&first), &again), Published::Same);

            // A relay more in the same epoch is another root for it.
            let three = [two[0].clone(), two[1].clone(), entry(3)];
            let more = manifest(&first_keys, 700, &three);
            assert_eq!(published(Some(&first), &more), Published::Other);

            // A descriptor that a relay signed again is another root too.
            let signed_again = manifest(&first_keys, 700, &[two[0].clone(), entry(2)]);
            assert_eq!(published(Some(&first), &signed_again), Published::Other);

            // Another key set in the same epoch is another root too.
            let rotated = manifest(&keys(0x80), 700, &two);
            assert_eq!(published(Some(&first), &rotated), Published::Other);

            // The next epoch signs the new set.
            let next = manifest(&first_keys, 701, &three);
            assert_eq!(published(Some(&first), &next), Published::Nothing);
        });
    }

    #[test]
    fn rotate_takes_the_next_keyset_epoch_alone() {
        on_a_signing_stack(|| {
            // REL-037: the step of one is the only bound of the epoch.
            assert!(is_next_epoch(1, 2));
            assert!(!is_next_epoch(1, 1));
            assert!(!is_next_epoch(2, 1));
            assert!(!is_next_epoch(1, 3));
            assert!(!is_next_epoch(u64::MAX, 0));

            let mut tag = [0u8; 8];
            OsRng.try_fill_bytes(&mut tag).unwrap();
            let root = std::env::temp_dir().join(format!("umbra-signer-test-{}", hex::write(&tag)));
            std::fs::create_dir_all(&root).unwrap();

            let chain = root.join("keychain");
            keygen(&root.join("first"), FIRST_KEYSET_EPOCH).unwrap();
            keygen(&root.join("same"), FIRST_KEYSET_EPOCH).unwrap();
            keygen(&root.join("far"), FIRST_KEYSET_EPOCH + 2).unwrap();
            keygen(&root.join("next"), FIRST_KEYSET_EPOCH + 1).unwrap();

            // A set of the same epoch and a set two above sign no link.
            assert!(rotate(&root.join("first"), &root.join("same"), &chain, None).is_err());
            assert!(rotate(&root.join("first"), &root.join("far"), &chain, None).is_err());
            assert!(!chain.exists());

            rotate(&root.join("first"), &root.join("next"), &chain, None).unwrap();
            assert!(chain.exists());

            std::fs::remove_dir_all(&root).unwrap();
        });
    }

    #[test]
    fn a_result_moves_a_class_one_step_in_one_epoch() {
        let relay = [7u8; 32];
        let result = |class, passed, epoch| ClassResult {
            relay_id: relay,
            class,
            passed,
            epoch,
        };

        let mut state = ClassState::new();
        // No result: the relay takes the class that its operator declares
        // (§10.2, the provisional directory).
        assert_eq!(
            listed_class(&relay, 2, &[], &mut state, 1_000, false),
            Some(2)
        );

        // REL-095, REL-096: a failed test at C1 lists the relay at C0 in
        // the next manifest, two steps at once.
        let mut results = vec![result(1, false, 1_001)];
        assert_eq!(
            listed_class(&relay, 2, &results, &mut state, 1_002, false),
            Some(0)
        );

        // REL-001: a newer pass verifies the declared class again, and the
        // listing rises one step in each 168 epochs. The first step comes
        // 168 epochs after the first listing.
        results.push(result(1, true, 1_003));
        assert_eq!(
            listed_class(&relay, 2, &results, &mut state, 1_004, false),
            Some(0)
        );
        assert_eq!(
            listed_class(&relay, 2, &results, &mut state, 1_168, false),
            Some(1)
        );
        assert_eq!(
            listed_class(&relay, 2, &results, &mut state, 1_169, false),
            Some(1)
        );
        assert_eq!(
            listed_class(&relay, 2, &results, &mut state, 1_335, false),
            Some(1)
        );
        assert_eq!(
            listed_class(&relay, 2, &results, &mut state, 1_336, false),
            Some(2)
        );

        // The state file holds the class and the epoch of the last step.
        let read = read_class_state(&class_state_text(&state)).unwrap();
        assert_eq!(read, state);
        assert_eq!(
            read.get(&relay),
            Some(&Staged {
                class: 2,
                stepped_at: 1_336
            })
        );

        // REL-197: a failed test at C0 takes the relay out of the listing,
        // and a newer pass lists it at C0 first.
        results.push(result(0, false, 1_400));
        assert_eq!(
            listed_class(&relay, 2, &results, &mut state, 1_401, false),
            None
        );
        results.push(result(0, true, 1_402));
        assert_eq!(
            listed_class(&relay, 2, &results, &mut state, 1_403, false),
            Some(0)
        );
        assert_eq!(
            listed_class(&relay, 2, &results, &mut state, 1_504, false),
            Some(1)
        );
    }

    #[test]
    fn a_revoked_measurer_is_in_the_root_of_the_manifest() {
        on_a_signing_stack(|| {
            let keys = keys(0x30);
            let keyset = keyset_bytes_with(&keys, FIRST_KEYSET_EPOCH, INDEPENDENT_COUNT).unwrap();
            let signers: Vec<u8> = (0u8..).take(AUTHORITY_COUNT).collect();

            // REL-105: the root names the measurer.
            let manifest = sign_manifest_revoking(
                &keys,
                &keyset,
                &signers,
                700,
                vec![entry(3)],
                &BlocList::v1(),
                &[[0x4D; 16]],
                &mut OsRng,
            )
            .unwrap();

            let parsed = RelayManifest::parse(&manifest).unwrap();
            let root = DirectoryRoot::parse(parsed.root).unwrap();
            assert_eq!(root.revoked, vec![[0x4D; 16]]);

            let (keyset, _) = DirectoryKeySet::parse(&keyset).unwrap();
            let mut consensus = Consensus::new(keyset, 0).unwrap();
            assert!(
                RelaySet::accept(&mut consensus, &parsed, &BlocList::v1(), 700 * 3_600).is_ok()
            );

            assert_eq!(
                hex::read_array::<16>(&hex::write(&[0x4D; 16])),
                Some([0x4D; 16])
            );
            assert_eq!(hex::read_array::<16>("4d"), None);
        });
    }

    #[test]
    fn a_manifest_takes_512_removed_links_and_no_more() {
        let link = |index: u16, epoch: u64| {
            let mut other = [0xFF; 32];
            other[..2].copy_from_slice(&index.to_be_bytes());
            LinkRemoval::of(epoch, [0; 32], other)
        };

        let max = u16::try_from(LINK_REMOVALS_MAX).unwrap();
        let full: Vec<LinkRemoval> = (0..max).map(|index| link(index, 700)).collect();
        assert_eq!(live_removals(&full, &[], 700), (full.clone(), 0));

        // A second verdict of one link and a link past its life count for
        // nothing.
        let mut same = full.clone();
        same.push(link(0, 699));
        same.push(link(max, 700 - LINK_REMOVAL_EPOCHS - 1));
        same.push(link(max + 1, 701));
        assert_eq!(live_removals(&same, &[], 700), (full.clone(), 0));

        // One live link more leaves the oldest one out, and the run goes
        // on: the manifest carries the newest 512.
        let mut over: Vec<LinkRemoval> = (0..max)
            .map(|index| link(index, if index == 7 { 698 } else { 700 }))
            .collect();
        over.push(link(max, 700));

        let (carried, left_out) = live_removals(&over, &[], 700);
        assert_eq!((carried.len(), left_out), (512, 1));
        assert!(!carried.contains(&link(7, 698)));
        assert!(carried.contains(&link(max, 700)));

        // The links of a relay that the search expelled take no place.
        let mut far = [0xFF; 32];
        far[..2].copy_from_slice(&3u16.to_be_bytes());
        let (carried, left_out) = live_removals(&over, &[far], 700);
        assert_eq!((carried.len(), left_out), (512, 0));
        assert!(!carried.contains(&link(3, 700)));
        assert!(live_removals(&over, &[[0; 32]], 700).0.is_empty());
    }

    #[test]
    fn a_verdict_of_a_later_epoch_hides_no_live_verdict_of_its_link() {
        let live = LinkRemoval::of(690, [1; 32], [2; 32]);
        let later = LinkRemoval::of(900, [1; 32], [2; 32]);

        // The verdict of the later epoch is outside its life, and the live
        // one of the same link stays. Before this, the later one took its
        // place first, and the manifest carried no removal of the link.
        assert_eq!(live_removals(&[later, live], &[], 700), (vec![live], 0));

        // An epoch at the end of its range wraps nothing.
        let last = LinkRemoval::of(u64::MAX, [1; 32], [2; 32]);
        assert!(in_life(&last, u64::MAX));
        assert!(!in_life(&last, 700));
        assert_eq!(live_removals(&[last], &[], 700), (Vec::new(), 0));
    }

    #[test]
    fn the_count_reaches_the_floor_when_each_ingress_relay_has_a_chain_alone() {
        on_a_signing_stack(|| {
            let blocs = BlocList::v1();
            // The relay `seed` of the operator `operator` in `code`: the
            // ingress relay of layer 1, or a chain relay of `layer`.
            let relay = |seed: u8, operator: u8, code: &[u8; 2], layer: u8| {
                let is_ingress = layer == 1;
                let relay_roles = if is_ingress {
                    roles::INGRESS_OFFERED | roles::CHAIN
                } else {
                    roles::QUEUE | roles::CHAIN
                };

                let descriptor = descriptor(seed, relay_roles, 0);
                let listing = Listing {
                    descriptor: &descriptor,
                    operator_id: [operator; 32],
                    class: 1,
                    is_ingress,
                };

                let entry = entry_of(
                    &listing,
                    Admission::Fixed {
                        layer: layer.max(2),
                    },
                )
                .unwrap();

                Candidate {
                    bloc: blocs.bloc_of(code),
                    ..Candidate::from_entry(&RelayEntry::parse(&entry).unwrap(), &blocs)
                }
            };

            // Three operators, and hop 1 and hop 3 in two blocs.
            let apart = [
                relay(1, 1, b"US", 1),
                relay(2, 2, b"US", 2),
                relay(3, 3, b"SE", 3),
            ];

            assert_eq!(ingress_with_no_chain(&apart), None);
            assert!(count_stands(AUTHORITY_FLOOR, &apart));

            // REL-142: the relay set of one operator carries no chain, thus
            // the count stays below the floor over it.
            let one_operator = [
                relay(1, 1, b"US", 1),
                relay(2, 1, b"US", 2),
                relay(3, 1, b"SE", 3),
            ];
            assert_eq!(
                ingress_with_no_chain(&one_operator),
                Some(one_operator[0].relay_id)
            );
            assert!(!count_stands(AUTHORITY_FLOOR, &one_operator));
            assert!(count_stands(AUTHORITY_FLOOR - 1, &one_operator));

            // One ingress relay with no chain holds the count down, beside
            // one that has a chain: hop 1 and hop 3 in one bloc.
            let lone = relay(4, 4, b"FI", 1);
            let mut mixed = apart.to_vec();
            mixed.push(lone);
            assert_eq!(ingress_with_no_chain(&mixed), Some(lone.relay_id));
            assert!(!count_stands(AUTHORITY_FLOOR, &mixed));

            // A set with no ingress relay gives no client a chain.
            assert!(!count_stands(AUTHORITY_FLOOR, &apart[1..]));
            assert!(count_stands(INDEPENDENT_COUNT, &apart[1..]));
        });
    }
}
