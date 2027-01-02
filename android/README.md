# The Android app

A thin Kotlin and Compose shell over `umbra-ffi`. Each network, ratchet,
queue, onion, and store function stays on the Rust side.

The shell holds:

- the views;
- the keystore adapter of Part 14 §14.6.4;
- the platform rules of Part 14 §14.6.6.

## Build

The build needs these tools:

- Android Studio, which brings the JDK and the SDK;
- the NDK;
- `cargo-ndk`;
- the Rust targets `aarch64-linux-android` and `x86_64-linux-android`.

```sh
sdkmanager "ndk;28.2.13676358" "platforms;android-37.0"
cargo install cargo-ndk --locked
rustup target add aarch64-linux-android x86_64-linux-android

scripts/android.sh              # the shared libraries and the Kotlin bindings
cd android && ./gradlew :app:assembleDebug
```

`scripts/android.sh` writes `app/src/main/jniLibs` and
`app/src/main/kotlin-generated`. Git ignores the two, because a build makes
them again. Run the script again after each change of `umbra-ffi`.

The script refuses an NDK of a version other than `ndkVersion`, and it
checks each library for 16 KB pages (Part 14 `IMP-021`). The release build
checks its APK for the same pages (`IMP-022`). To check another APK, run the
same script:

```sh
scripts/apkcheck.sh android/app/build/outputs/apk/debug/app-debug.apk
```

## Release build

A release takes its network from the deployment (`deploy/ansible`). Run
`bash scripts/release-network.sh` from the repo root first. It writes four
files to `app/src/release/assets`:

1. the key set of the directory;
2. the key of the notification server;
3. the pins of the directory;
4. `umbra-network.properties`.

The release build reads two values of `umbra-network.properties`:

- `invitation_host`, the host of the App Link of an invitation (`IDN-123`);
- `shipped_epoch`, the epoch that the build ships (Part 10 `REL-045`). The
  app refuses each manifest of an epoch before it.

The release build fails in these conditions:

- The file is absent.
- The epoch is absent or zero.
- The host is no host name, or is the host of the devnet.

Run the script again before each release, thus the epoch is a recent one.

After `assembleRelease`, the task `checkReleaseApk` runs
`scripts/apkcheck.sh` on the APK (Part 14 `IMP-022`). A fault ends the
build. The script needs the build-tools 35 or newer. On Windows, the task
runs the bash of Git for Windows. `-Pumbra.bash=<path>` names another bash.

No alert of GitHub reads the Gradle graph (Part 14 §14.2.7). Thus check
each library of the release build against the advisory database before you
give out the build. Run this from `android/` after the build; it needs `gh`
with a login:

```sh
grep -oE '(groupId|artifactId|version): "[^"]*"' \
    app/build/outputs/sdk-dependencies/release/sdkDependencies.txt |
  cut -d'"' -f2 | paste - - - |
  while read -r group artifact version; do
    gh api "advisories?ecosystem=maven&affects=$group:$artifact@$version" \
      --jq ".[] | \"$group:$artifact@$version \(.ghsa_id) \(.severity)\""
  done
```

Each line of the output is an advisory. Update the library, or write down
why the advisory does not apply to the app.

| Advisory | Library | Why it does not apply |
| --- | --- | --- |
| GHSA-xxph-c9ww-hj94 | `guava` 33.3.1-android, which CameraX takes | It needs Java deserialization of foreign data. The app deserializes no Java object, and R8 removes the three named classes from the release build. |

A release ships the `arm64-v8a` library alone. The `x86_64` library is for
the emulator, and the debug build alone holds it.

## Dependency verification

`gradle/verification-metadata.xml` holds the SHA-256 of each artifact that
the build reads. Gradle stops the build when an artifact has another hash,
or when the file does not list it.

After a change of a dependency or of a plugin, write the file again:

```sh
cd android
./gradlew --no-configuration-cache --write-verification-metadata sha256     :app:assembleDebug :app:assembleRelease :app:lintRelease
```

Read the difference of the file before the commit. A new line is a new
artifact, and a changed hash of an old version is a fault.

The file comes from a build on Windows. `aapt2` has one artifact for each
host system, thus a first build on Linux or macOS adds its line with the
same command.

## Icons

The app reads its icons at run time from SVG files of Font Awesome. The
repository holds the Free set in `app/src/main/assets/fa`, under CC BY 4.0.

An icon of `app/src/main/assets/fa-pro` wins over the same name in the Free
set. Git ignores that folder, because a Pro file must not sit in a public
repository. The app uses the `light` style of Pro when that folder holds it.

To add a new icon:

1. Copy `svgs/light/<name>.svg` of the Pro package into `fa-pro`.
2. Copy the Free file of that name into `fa`. A Free file names "Font
   Awesome Free" in its first comment.

An icon that the Free set does not hold takes the Free file of a near icon
under its name, as `shield-check` takes `shield-halved`.

## Talk to the release app from a terminal

`umbra-cli` is a text client of the release network, for tests by hand,
as of the alerts of a priority conversation. It reads the assets of
`app/src/release/assets`, and it keeps its store in `target/umbra-cli`.
Its keystore is a key in a file, thus use it for tests alone.

```sh
cargo run -p umbra-ffi --features bindings --bin umbra-cli
```

Type `/invite`, and open the link on the phone. Each other line goes to
the contact as a message. `/help` lists the commands.

## Run against a local network

```sh
scripts/devnet.sh               # seven relays on the ports 7441 to 7447 and
                                # the NDR on 7450, with their state in
                                # target/devnet
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

The debug build trusts the test authority of `tests/fixtures/tls` and dials
10.0.2.2, which is the machine of the developer as an emulator sees it. The
secrets of that network are in the repository, thus it protects nothing.

The release build holds the network of `scripts/release-network.sh` alone
("Release build" above).

Two emulators make one conversation:

1. The first emulator invites and copies the link.
2. The second emulator pastes the link and accepts.

The clipboard of an emulator is the clipboard of the machine.

### The network in Docker

Docker runs the same network with no Rust toolchain. The image builds the
servers, and `compose.devnet.yaml` publishes the two ingress relays, 7441
and 7446. The state stays in a volume.

```sh
docker compose -f compose.devnet.yaml up --build   # in the root of the repository
docker compose -f compose.devnet.yaml down -v      # stops the network and deletes its state
```

### A phone on the local network

A phone reaches the relays at the address of the machine on the local
network. The relays list that address, and the build dials it:

```sh
UMBRA_DEVNET_HOST=192.168.1.254 scripts/devnet.sh
./gradlew :app:assembleDebug -Pumbra.devnetHost=192.168.1.254   # in android/
```

An emulator reaches that address too, thus one build serves both.

The firewall of the machine must let the phone in on the ports 7441 and
7446, the two ingress relays. The other relays take connections from the
relays alone.

In Docker, the ports must listen on each interface:

```sh
UMBRA_DEVNET_HOST=192.168.1.254 UMBRA_DEVNET_BIND=0.0.0.0 \
    docker compose -f compose.devnet.yaml up --build
```

## Limits of the shell

- A locked client takes no record. The auto-lock comes 15 minutes after the
  last action of the user by default, thus delivery in the background lasts
  that long (Part 8 §8.4.1).
- Doze can suspend the network of a foreground service on a device that does
  not move. In Direct mode the setup asks the user for the exemption from the
  battery optimization, which needs the permission
  `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`.
- After a restart of the device, the watch of Direct mode starts at the first
  unlock of the device and not before (Part 8 `NTF-156`). The app holds the
  permission `RECEIVE_BOOT_COMPLETED` for that start. A force stop of the app
  ends the watch until the user opens the app.
- The wrapping key of the keystore asks for no biometric and no device
  credential at each use.
