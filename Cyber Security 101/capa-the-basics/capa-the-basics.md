# TryHackMe - CAPA: The Basics

- **Platform:** TryHackMe (`Cyber Security 101`)
- **Topic:** Static capability analysis with FLARE `capa`
- **Sample:** `cryptbot.bin` (32-bit Windows PE)
- **Tools:** `capa`, PowerShell, `capa Explorer Web`

## Task 1 Introduction

I started the room by reading the overview and booting up the lab machine. The goal here is to get comfortable using Mandiant FLARE's `capa` to inspect what an unknown binary can do without immediately jumping into a disassembler.

## Task 2 Tool Overview: how CAPA Works

To start analyzing the sample, I ran `capa` directly against `cryptbot.bin` in PowerShell:

```powershell
capa.exe .\cryptbot.bin
```

I also reviewed the core CLI flags used to control how much detail `capa` prints:

| Flag | Long Form | Syntax | What It Does |
| :--- | :--- | :--- | :--- |
| `-h` | `--help` | `capa -h` | Prints the help menu and available parameters. |
| `-v` | `--verbose` | `capa.exe <file> -v` | Shows a more detailed report, including matched rule metadata and function/code locations. |
| `-vv` | `--vverbose` | `capa.exe <file> -vv` | Outputs a very verbose breakdown down to the exact matched features (APIs, strings, constants, and offsets). |

The task also points to reading a saved output file using PowerShell's `Get-Content` (`Get-Content .\cryptbot.txt`). Since I already ran `capa.exe .\cryptbot.bin` and went through the results directly in my terminal, I did not rely on the pre-generated text file - though `Get-Content` is useful when reviewing saved verbose reports later.

## Task 3 Dissecting CAPA Results Part 1: General Information, MITRE and MAEC

Next, I broke down the first three sections of the `capa` output for `cryptbot.bin`.

The header gives the basic file metadata and hashes. Here, `cryptbot.bin` is analyzed statically (`static`) as a 32-bit Windows PE executable (`pe`, `i386`), with SHA256 `ae7bc6b6f6ecb206a7b957e4bb86e0d11845c5b2d9f7a00a482bef63b567ce4c`:

![General information table from capa output showing hashes and PE architecture for cryptbot.bin](assets/t3q1.png)

In the **ATT&CK Tactic / Technique** table, `capa` flagged `Defense Evasion` techniques - specifically `Obfuscated Files or Information` (`T1027`), its sub-technique `Indicator Removal from Tools` (`T1027.005`), and `Virtualization/Sandbox Evasion::System Checks` (`T1497.001`). That already signals the binary tries to hide indicators and check whether it is running inside a sandbox or VM:

![MITRE ATT&CK section of capa output highlighting T1027, T1027.005, and T1497.001 under Defense Evasion](assets/t3q2.png)

The **MAEC** (Malware Attribute Enumeration and Characterization) section classifies the sample under `malware-category: launcher`, meaning it is built to write a file to disk and run it. Another common MAEC category covered in this task is `downloader`, assigned when a sample exhibits behaviors like fetching additional payloads or resources from the internet.

![MAEC table in capa output showing malware-category set to launcher](assets/t3q3.png)

## Task 4 Dissecting CAPA Results Part 2: Malware Behavior Catalogue

MBC (Malware Behavior Catalog) complements MITRE ATT&CK with malware-focused behaviors. While `Objective` corresponds to ATT&CK tactics in the context of malware behavior, MBC breaks things down further into **behaviors** and **micro-behaviors**.

A few key MBC entries covered here that come up often during triage:
- `Create Process` (micro-behavior `C0017`)
- `Virtual Machine Detection` (behavior `B0009`)
- `Encode Data` (micro-behavior covering data obfuscation such as Base64 and XOR)
- `HTTP Communication` (micro-behavior for binaries capable of initiating HTTP requests)

## Task 5 Dissecting CAPA Results Part 3: Namespaces

The way I look at **namespaces** is as hierarchical categories that group detected behaviors into logical buckets. Knowing the top-level namespaces (TLNs) makes it much quicker to scan a report for what matters:

- `anti-analysis` - Top-level namespace for evasion techniques like obfuscation, packing, and anti-debugging.
  - `anti-analysis/obfuscation` - Rules for known obfuscators such as Dotfuscator and SmartAssembly.
  - `anti-analysis/anti-vm/vm-detection` - Sub-namespace containing rules for detecting VM environments.
- `persistence` - Top-level namespace for behaviors related to establishing and maintaining access on a compromised system.
- `nursery` - Staging ground for rules that are not fully polished yet.

## Task 6 Dissecting CAPA Results Part 4: Capability

If namespaces are the categories that group behaviors, **capabilities** are the specific actions or features inside those categories - telling us what the binary can actually do (like sending an HTTP request or encrypting files).

Each capability is defined in a YAML rule file, typically matching the rule name in lowercase with hyphens:
- Capability `check HTTP status code` maps to `check-http-status-code.yml`.
- Rule file `reference-anti-vm-strings.yml` corresponds to the `reference anti-VM strings` capability.
- Capability `run PowerShell expression` belongs to the `load-code` top-level namespace.

To see how a rule actually triggers, I inspected [`check-for-windows-sandbox-via-registry.yml`](https://github.com/mandiant/capa-rules/blob/master/anti-analysis/anti-vm/vm-detection/check-for-windows-sandbox-via-registry.yml) in the `capa-rules` repository. Under `features:` (`and:`), all conditions have to match together - including the Windows API call `RegOpenKeyEx` (alongside `RegEnumValue`), a `RunOnce` registry path substring, and a `wmic` query checking for `WDAGUtilityAccount`:

![Rule definition for check-for-windows-sandbox-via-registry.yml on GitHub highlighting RegOpenKeyEx under features](assets/t6q4.png)

## Task 7 More Information, More Fun!

Reading `-v` or `-vv` output in a terminal gets noisy fast on larger binaries. Running `capa` with `-j` exports the analysis into a `.json` file, which can then be loaded into **capa Explorer Web** to explore the results interactively in a browser instead of scrolling through raw terminal output. Inside the web UI, the **Global Search Box** makes it easy to filter down capabilities, namespaces, and matches.

![capa Explorer Web start page showing options to upload a JSON report or preview results](assets/t7.png)

## Task 8 Conclusion

`capa` is a solid tool for fast static triage: instead of identifying a malware family by signature, it tells you *what a binary is capable of doing* and maps those capabilities to MITRE ATT&CK, MBC, and MAEC. Walking through `cryptbot.bin` also helped clarify how rules are organized into namespaces and built from low-level features (APIs, strings, and conditions), which makes it much easier to interpret `capa` output before diving deeper into reverse engineering.
