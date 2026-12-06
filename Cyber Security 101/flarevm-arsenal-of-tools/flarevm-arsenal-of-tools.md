# TryHackMe - FlareVM: Arsenal of Tools

- **Platform:** TryHackMe (`Cyber Security 101`)
- **Topic:** Static and dynamic malware analysis basics on Windows (`FlareVM`)
- **Samples:** `cryptominer.bin`, `possible_medusa.txt`, `windows.exe`, `cobaltstrike.exe` (`C:\Users\Administrator\Desktop\Sample`)
- **Tools:** `Process Explorer`, `PEStudio`, `CFF Explorer`, `Wireshark`

## Task 1 Introduction

In Task 1, I briefly read about what FlareVM is. It is a Windows-based virtual machine containing a comprehensive collection (or toolkit, as you might call it) of tools for Forensics, Logic Analysis, and Reverse Engineering (as in the acronym), and it is mainly made for reverse engineers, malware analysts, incident responders, forensic investigators, and penetration testers.

## Task 2 Arsenal of Tools

In Task 2, I got to know what tools are included in FlareVM and how they are grouped into categories:

### Reverse Engineering & Debugging
- **Ghidra** - NSA-developed open-source reverse engineering suite.
- **x64dbg** - Open-source debugger for binaries in `x64` and `x86` formats.
- **OllyDbg** - Debugger for reverse engineering at the assembly level.
- **Radare2** - Open-source platform for reverse engineering.
- **Binary Ninja** - Tool for disassembling and decompiling binaries.
- **PEiD** - Packer, crypter, and compiler detection tool.

### Disassemblers & Decompilers
- **CFF Explorer** - PE editor designed to analyze and edit Portable Executable (`PE`) files.
- **Hopper Disassembler** - Debugger, disassembler, and decompiler.
- **RetDec** - Open-source decompiler for machine code.

### Static & Dynamic Analysis
- **Process Hacker** - Memory editor and process watcher.
- **PEview** - Portable Executable (`PE`) file viewer for analysis.
- **Dependency Walker** - Tool for displaying an executable's DLL dependencies.
- **DIE (Detect It Easy)** - Packer, compiler, and crypter detection tool.

### Forensics & Incident Response
- **Volatility** - RAM dump analysis framework for memory forensics.
- **Rekall** - Framework for memory forensics in incident response.
- **FTK Imager** - Disk image acquisition and analysis tool for forensic use.

### Network Analysis
- **Wireshark** - Network protocol analyzer for capturing and examining traffic.
- **Nmap** - Vulnerability detection and network mapping tool.
- **Netcat** - Tool for reading and writing data across network connections.

### File Analysis
- **FileInsight** - Program for looking through and editing binary files.
- **Hex Fiend** - Fast and lightweight hex editor.
- **HxD** - Hex editor for viewing and editing binary files.

### Scripting & Automation
- **Python** - Scripting language used for automation with security modules and tools.
- **PowerShell Empire** - Framework for PowerShell post-exploitation.

### Sysinternals Suite
- **Autoruns** - Shows what executables are configured to run during system boot-up.
- **Process Explorer** - Provides detailed information about running processes.
- **Process Monitor** - Monitors and logs real-time file system, registry, and process/thread activity.

## Task 3 Commonly Used Tools for Investigation

In Task 3, I read about another few tools in the toolkit, saw examples of how to use them, and also ran them on the machine against the prepared files in `C:\Users\Administrator\Desktop\Sample`. Specifically, I used `Process Explorer`, `PEStudio`, and `CFF Explorer` to find the answers for the task.

First, I opened `Process Explorer` and checked `smss.exe` (PID `288`), which sits directly under the `System` process (PID `4`):

![Process Explorer properties for smss.exe showing System (4) as the parent process](assets/t3s1.png)

Next, I opened `cryptominer.bin` in `PEStudio` to inspect its static properties. From the main overview, I got its SHA256 hash (`E9627EBAAC562067759681DCEBA8DDE8D83B1D813AF8181948C549E342F67C0E`), and under the `functions` tab I saw that it has `102` functions:

![PEStudio overview for cryptominer.bin showing its SHA256 hash E9627EBAAC562067759681DCEBA8DDE8D83B1D813AF8181948C549E342F67C0E](assets/t3s2.png)

![PEStudio functions tab for cryptominer.bin showing 102 functions](assets/t3s3.png)

Then I opened `possible_medusa.txt` in `CFF Explorer`. Even with a `.txt` extension, checking its properties gave me the MD5 hash (`646698572AFBBF24F50EC5681FEB2DB7`), and under the `Dos Header` section I found the `e_magic` value `5A4D` (`MZ`, showing it is a PE executable):

![CFF Explorer summary for possible_medusa.txt highlighting its MD5 hash 646698572AFBBF24F50EC5681FEB2DB7](assets/t3s4.png)

![CFF Explorer Dos Header section for possible_medusa.txt showing e_magic set to 5A4D](assets/t3s5.png)

## Task 4 Analyzing Malicious Files

During Task 4, I had a chance to do more practical tasks using the tools on the samples in `C:\Users\Administrator\Desktop\Sample`.

First, I looked through the malicious `windows.exe` file in `PEStudio` to inspect its static properties and find its entropy, which came out to `7.999` (indicating likely packing or encryption). Then I checked the `manifest` tab and found that this file has `requireAdministrator` privileges set under `requestedExecutionLevel`:

![PEStudio overview for windows.exe highlighting an entropy value of 7.999](assets/t4s1.png)

![PEStudio manifest section for windows.exe showing requestedExecutionLevel set to requireAdministrator](assets/t4s2.png)

Then I went to `cobaltstrike.exe` in `PEStudio` looking for its `imphash`, which I found very quickly in the properties list (`92EEF189FB188C541CBD83AC8BA4ACF5`):

![PEStudio overview for cobaltstrike.exe highlighting the imphash field](assets/t4s3.png)

After that, I switched from `PEStudio` to `Process Explorer` and `Wireshark`. In `Process Explorer` (`TCP/IP` tab for `cobaltstrike.exe`, PID `5044`), I found the IP address `cobaltstrike.exe` was trying to connect to (`47[.]120[.]46[.]210`, state `SYN_SENT`). Since the port was cut off there, I checked the packet capture (`cobaltstrike_capture.pcapng`) in `Wireshark` filtered by `ip.addr == 47.120.46.210`, where I saw it connecting to TCP port `81`:

![Process Explorer TCP/IP properties for cobaltstrike.exe showing a SYN_SENT connection attempt to 47.120.46.210](assets/t4s4.png)

![Wireshark packet capture filtered on 47.120.46.210 showing TCP SYN packets sent to destination port 81](assets/t4s5.png)

Lastly, in `Process Explorer` I checked its process hierarchy and saw that its parent process is `explorer.exe`.
