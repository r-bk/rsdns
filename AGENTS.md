# Working in this repository

These rules apply to agents and humans alike. Where they cover a topic, they
take precedence over user-level or global agent instructions on that topic.
User-level rules about machine resources, file access and the location of
worktrees still apply.

## Project

rsdns is a DNS client library: it writes queries, reads responses and sends
them over UDP and TCP.

| Path                       | What                                        |
| -------------------------- | ------------------------------------------- |
| `src/`                     | the library                                 |
| `templates/`, `build.rs`   | the code of the clients, generated at build |
| `tighterror.kdl`           | the errors, generated at build              |
| `bench/`                   | the benchmarks, run with criterion          |
| `fuzz/`                    | the fuzz targets, a workspace of their own  |
| `tests/`                   | the integration tests                       |
| `tests/interop/`           | the real servers of `tests/interop.rs`      |
| `tests/interop/types.rs`   | the interop tests of the data types         |
| `.github/workflows/ci.yml` | the CI, on every pull request and on `main` |
| `deny.toml`                | dependency policy, checked by cargo-deny    |
| `CHANGELOG.md`             | what each release changes, for users        |

## Checks

The CI runs on every pull request. Before pushing, run at least:

- `cargo +nightly fmt -- --check --config imports_granularity=Crate`, and
  the same with `--manifest-path fuzz/Cargo.toml`
- `cargo clippy --all-features --all-targets` and
  `cargo clippy --no-default-features --all-targets`, with no warnings
- `cargo test --all-features` and `cargo test --no-default-features`
- `cargo +nightly doc --all-features --no-deps`, with
  `RUSTDOCFLAGS="--cfg docsrs --deny warnings"`
- `tests/interop/run.sh`, which needs rootful Docker on linux/amd64: it
  starts real servers in containers and runs the tests of
  `tests/interop.rs` against them

The CI also builds and tests every feature on Linux and Windows, on stable,
beta and the oldest supported Rust, runs the interop tests, runs cargo-deny
and runs the tests under miri.

## Code

- Format with the rustfmt defaults, except for imports. Imports from the same
  crate are merged into one `use` item, as rustfmt merges them with
  `imports_granularity = "Crate"`
  ([option](https://github.com/rust-lang/rustfmt/blob/main/Configurations.md#imports_granularity)).
  The option is unstable, so only nightly rustfmt applies it: run
  `cargo +nightly fmt -- --config imports_granularity=Crate`, and the same
  with `--manifest-path fuzz/Cargo.toml`. The CI checks both.
- Declare no items inside macro calls: rustfmt does not format them, and
  `cargo fmt` skips a module declared there. Code that only the clients need
  takes `#[cfg(any(client, test))]`. `build.rs` sets `client` when a client
  feature is on.
- No comments, with four exceptions:
  - Doc comments on public items. The crate warns on `missing_docs`, and the
    CI denies warnings.
  - Tests: every test case says what it exercises and what it simulates,
    and the steps inside it say what each one does.
  - `// SAFETY:` on every unsafe block.
  - The `# Safety` section of every `unsafe fn`.
- ASCII only, in code, docs and commit messages. Write non-ASCII test data as
  `\u{..}` escapes or as byte strings.
- Reading a message never panics, whatever bytes arrive: the bytes come from
  the network, and a malformed message is an error. The fuzz targets in
  `fuzz/` exercise this.
- When rsdns starts to read the data of a type, add records of the type to
  a zone in `tests/interop/`, usually `types.zone`, and a test of their data
  to `tests/interop/types.rs`, so that the interop tests read every type
  from a real server.
- `build.rs` generates the clients from the files in `templates/`. Edit the
  templates, never the generated code.
- `build.rs` generates the errors from `tighterror.kdl` with
  [tighterror](https://docs.rs/tighterror). Every category and error sets its
  `num`, which `explicit-layout` checks. A new error takes a `num` above
  every number used so far in its category, a new category one above every
  category number, and the number of a removed one is never reused.
- The oldest supported Rust is the `rust-version` in `Cargo.toml`, and the CI
  builds and tests on it. Use no language or library feature newer than it.
  Raising it is a commit of its own, with a changelog entry.

## Unsafe code

- Unsafe code is kept only where it makes rsdns faster. A new unsafe block
  comes with numbers from `bench/` that show the gain.
- Unsafe code has no undefined behaviour. The CI runs the tests under miri.
- Every unsafe block comes with a `// SAFETY:` comment that says why the
  code is sound. `Cargo.toml` denies the clippy lint
  `undocumented_unsafe_blocks`, which checks this.
- Every `unsafe fn` has a `# Safety` section in its doc comment that lists
  what the caller must guarantee.

## Performance

- A change made for speed, or one that can change it, comes with criterion
  numbers from `bench/` before and after the change, in the pull request.
- Run benchmarks one at a time, pinned to one core, for example with
  `taskset -c 7 cargo bench -p rsdns-benches --bench records`.

## RFCs

- Before relying on an RFC, follow the chain of RFCs that update or
  obsolete it. One that obsoletes it replaces it, and one that updates it
  changes only a part of it: take each rule from the newest RFC of the
  chain that changes that rule. `https://www.rfc-editor.org/info/rfc<n>`
  and `https://www.rfc-editor.org/rfc/rfc<n>.json` list the chain; the
  `.html` and `.txt` of an RFC do not. For example, RFC 8767 reverses the
  rule of RFC 2181 section 8 that a TTL with the high-order bit set is
  zero.

## Workflow

- Every change goes through a pull request. Nothing is pushed to `main`
  directly.
- Work on a branch named `<author>-<topic>`, for example `rbk-agents-md`, in
  a worktree of its own. Leave the primary checkout alone.
- Open pull requests as drafts. One logical step per pull request, and every
  code change in a commit of its own.
- A step that needs an unmerged pull request is stacked on it with
  `gh stack`.
- Review your own pull request when you open it, and fold the fixes into the
  commits before asking anyone else to review. An agent leaves the review to
  a sub-agent that gets only the pull request number or branch name and
  reviews the change against these rules.
- Only the maintainer decides when a pull request is merged. Agents never
  merge on their own.
- Pull requests land by rebase only: `gh pr merge -r`, or
  `gh stack merge --rebase` for a stack.
- A fix belongs in the commit that introduced the problem. Fold it in with
  `git commit --fixup=<commit>` and
  `GIT_SEQUENCE_EDITOR=: git rebase -i --autosquash <base>`, then bring that
  commit's message up to date. Never add a repair commit on top.

## Commit messages

### Title

The title is `topic: subject`.

- **topic** is the module or area the commit is mainly about, lowercase:

  | Topic                            | Covers                                   |
  | -------------------------------- | ---------------------------------------- |
  | `names`, `message`, `bytes`, ... | the module of that name under `src/`     |
  | `build`                          | `build.rs` and `templates/`              |
  | `errors`                         | `src/errors.rs` and `tighterror.kdl`     |
  | `bench`                          | `bench/`                                 |
  | `fuzz`                           | `fuzz/`                                  |
  | `tests`                          | `tests/`                                 |
  | `cargo`                          | manifests, `Cargo.lock` and dependencies |
  | `deny`                           | `deny.toml`                              |
  | `ci`                             | `.github/workflows/`                     |
  | `github`                         | other GitHub settings in `.github/`      |
  | `readme`                         | `README.md`                              |
  | `changelog`                      | `CHANGELOG.md`                           |
  | `agents`                         | `AGENTS.md`                              |

- A commit that changes no behaviour adds `coding:` as a second topic:
  `names: coding: extract the label check`. Use it for extracting functions,
  removing duplication, adding constants, reformatting, silencing a lint, and
  never for a commit that changes what the code does.
- A commit that only adds or changes tests starts its subject with `test`:
  `names: test the canonical order`. Never mark it `coding:`.
- The subject starts lowercase, is in the imperative mood, and is one plain
  phrase with no commas and no final period. A comma means a detail crept
  in; move it to the body.
- Say what the edit does, with the ordinary verb for it: add, remove,
  rename, extract, replace, move, accept, reject. Avoid verbs that describe
  the code rather than the edit, such as improve, enhance or refactor.

### Body

- Keep the message minimal: write the shortest message that answers what
  the diff leaves unanswered, without trading clarity for brevity.
- Explain why the change is made, in as few words as possible. A one-sentence
  body is complete.
- Explain how only when a reader would question the chosen way, and name the
  constraint behind it.
- Use the imperative mood for what the change does. A sentence that states a
  reason may be indicative.
- Describe the earlier state in the past: "Until now the reader dropped
  ...", never in the present tense.
- State every breaking change of the public API and every change of
  behaviour that a user can see.
- Justify every new dependency.
- Mention a commit hash only when it is on `main`. Branch hashes change on
  rebase.
- No trailers that credit tools or agents, such as Co-Authored-By.

## Pull requests

- A single-commit pull request takes its title and description from the
  commit: `gh pr create -f`.
- Any other pull request has a title like a commit subject, without a topic
  and starting with a capital letter, and a short cover letter: what the pull
  request does and why, in the voice of a commit message.
- No generated-by footers.
- Reference a pull request in another repository as `owner/repo#N`.

## Changelog

- `CHANGELOG.md` follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
  and tells the users of rsdns what each release changes. Write for them:
  name the API and the behaviour they see, and leave out how the change is
  made.
- An entry goes under `## [Unreleased]` and never names a version.
- Recording entries and sealing a version are two commits:
  `changelog: record <what changed>` and `changelog: seal <version>`. The
  commit that seals a version renames `## [Unreleased]` to the version and
  the day the release lands.
- A release is an annotated tag named `v<version>`, such as `v0.25.0`, on
  the commit that bumps the version in `Cargo.toml`. Its message is the tag
  name, a blank line, and one line per change. The maintainer publishes the
  crate.
