# Security policy

Detonator is a security tool, so bypasses matter. Thank you for reporting them.

## Reporting

- **A way for a plugin, MCP server or skill to escape the sandbox, reach your real files or keys, or reach the network:**
  please report it privately through GitHub's
  [private vulnerability reporting](https://github.com/shreyasudupi/hermes-plugin-detonator/security/advisories/new).
  Do not open a public issue for these.
- **A malicious behaviour Detonator misses, or a false alarm on a harmless plugin:** a normal
  [issue](https://github.com/shreyasudupi/hermes-plugin-detonator/issues) is fine. Please include
  a minimal, harmless example plugin, not real malware.

## Known limits

Reports are advisory evidence, not proof. The audit hooks run inside the same Python process as the
plugin, so a determined plugin could tamper with them or fake a clean result. Since v0.3.0 an outside
monitor (a tracer and a fake internet, in separate containers the plugin cannot reach) checks that
record from outside and catches a forged result, but it sees what the kernel does, not what the code
meant, and work done through io_uring is not traced (current Docker blocks it; the report warns when
it is allowed). Time bombs, sandbox checks and code paths the synthetic inputs do not trigger can also
evade a run. See the README for the full list.

On Linux the sandbox containers share the host's kernel (Docker is not a virtual machine), so a
kernel bug could let tested code out; Docker Desktop on macOS and Windows adds a virtual machine.
Skills are tested the same way: their text is only read on your computer, and their commands run
only in the sandbox.

The threat-feed check compares names and addresses with a local copy of public malware lists
(OpenSSF Malicious Packages via OSV, Datadog Security Labs). Its limits: brand-new malware is in no
list, so no match does not mean safe; the lists can be wrong (for packages, a record only one source
reports is shown as `reported_malicious_package`, not as confirmed; addresses are not graded that way,
so an address one report lists counts the same as one many list); and the copy lives in Detonator's data folder, where
malware already running as you could edit it. Detonator checks the copy's format and checksums before
every use, but those checksums are stored next to it, so they catch damage, not a determined attacker
on your own machine. The download itself runs in the same locked-down container as MCP package
downloads (read-only, no capabilities, never host networking), but Docker does not limit where that
container can connect: only the download script, `sandbox/feeds_build.py`, refuses any host other than
the two list hosts, and any redirect to another host. With a proxy configured, it connects through that
proxy.

## Supported versions

Only the latest release gets fixes.
