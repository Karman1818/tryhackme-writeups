# TryHackMe - REMnux: Getting Started

- **Platform:** TryHackMe (`Cyber Security 101`)
- **Topic:** Malware analysis basics with REMnux (static macro analysis, `INetSim`, memory forensics)
- **Samples:** `agenttesla.xlsm`, `possible_malicious.docx`, `wcry.mem`
- **Tools:** `oledump.py`, CyberChef, `INetSim`, Volatility 3 (`vol3`)

## Task 1 Introduction

I started by reading the room intro and got from it that REMnux is a Linux distribution specially prepared for dissecting malicious software and reverse engineering.

## Task 2 Machine Access

Then I jumped into Task 2 and accessed the REMnux lab machine.

![REMnux VM desktop environment on TryHackMe showing the tasks directory and Terminal Emulator](assets/t2s1.png)

## Task 3 File Analysis

In Task 3, the hands-on work started. I entered `/home/ubuntu/Desktop/tasks/agenttesla` and looked through it with `ls`:

```bash
cd /home/ubuntu/Desktop/tasks/agenttesla
ls
```

I found two files-`agenttesla.xlsm` and `possible_malicious.docx`-and following the task, I started with `agenttesla.xlsm`.

![Terminal showing ls output in ~/Desktop/tasks/agenttesla with agenttesla.xlsm and possible_malicious.docx](assets/t3s1.png)

I checked it with `oledump.py` to see how many data streams were inside the file and whether it contained any macros:

```bash
oledump.py agenttesla.xlsm
```

![oledump.py output for agenttesla.xlsm showing 6 data streams with m on A3 and M on A4](assets/t3s2.png)

From the output, stream `A3` has a lowercase `m` marker (meaning it contains only macro attributes without code, which isn't important here), while stream `A4` (`VBA/ThisWorkbook`) has an uppercase `M` marker-meaning it contains actual macro code, which is exactly what I was looking for.

With that info, I ran another check using the `-s 4` flag to inspect that macro more closely:

```bash
oledump.py agenttesla.xlsm -s 4
```

![Hex dump output of stream 4 from oledump.py before decompression](assets/t3s3.png)

I didn't get much out of it at first because VBA macro streams are stored compressed, so the raw output is just a mostly unreadable hex dump. Knowing that, I decided to decompress it with the `--vbadecompress` flag:

```bash
oledump.py agenttesla.xlsm -s 4 --vbadecompress
```

![Decompressed VBA macro code in stream 4 showing string obfuscation with asterisks and carets](assets/t3s4.png)

Decompressing it gave me the full macro code. The command string (`Sqtnew`) was still obfuscated with `*` and `^` characters, though not for long-since the VBA code itself shows them being stripped via `Replace(...)`, it was easy to deobfuscate using CyberChef's **Find / Replace** operation.

![CyberChef recipe using two Find / Replace operations to strip * and ^ and reveal the PowerShell command](assets/t3s5.png)

Here we can see the whole malicious macro and how it is supposed to work: it opens a hidden PowerShell window (`-WindowStyle hidden`) with execution policy bypassed (`-executionpolicy bypass`), generates a temporary `.tmp` file path and renames its extension to `.exe` (stored in `$TempFile`), downloads `Doc-3737122pdf.exe` from `hxxp://193[.]203[.]203[.]67/rt/Doc-3737122pdf.exe` using `Invoke-WebRequest`, and finally runs it with `Start-Process`.

Next, I also checked `possible_malicious.docx` with `oledump.py` and found that it has 16 data streams, with a macro marked `M` in data stream `8` (`Macros/VBA/ThisDocument`, 1,989,192 bytes).

![oledump.py output for possible_malicious.docx listing 16 data streams with a large macro in stream 8](assets/t3s6.png)

I decided to do the same thing with this file and inspect stream 8 using `-s 8` and `--vbadecompress`:

```bash
oledump.py possible_malicious.docx -s 8 --vbadecompress
```

I found a very long VBA macro that didn't use `*`/`^` character obfuscation like `agenttesla.xlsm`, though it still obfuscated its payload and API calls in other ways.

![Tail of the decompressed VBA macro from possible_malicious.docx showing MediaSection elements and the Base64 decoding loop](assets/t3s7.png)

After looking through this huge macro code, I found out that it hides a big payload split into an array called `MediaSection` (indexed up to `2747`), all encoded in Base64. To make it harder for antivirus to spot, the author obfuscated the Windows API calls-for example, using a fake alias name `WMCreateBackupRestorer` which points to the legitimate `CryptStringToBinaryW` function from `crypt32.dll` (used for decoding Base64 strings into raw binary data).

Then the macro runs a `For` loop (`For idx = 1 To UBound(MediaSection)`) through all 2,747 elements of `MediaSection`. In each step of the loop, it first checks the length of the decoded chunk (`MediaSectionLen`) and then writes those decoded raw bytes directly into memory at the pointer held in `WMCreateFileSink`, shifting the pointer forward (`WMCreateFileSink = WMCreateFileSink + MediaSectionLen`) so all 2,747 pieces get stitched together into one continuous payload inside memory.

## Task 4 Fake Network to Aid Analysis

After that, I started Task 4, in which I was supposed to learn how to use the `INetSim` tool. I started by checking my machine's IP with `ifconfig`, then went into `/etc/inetsim/inetsim.conf` and set `dns_default_ip` to my machine's IP (`10.113.130.93`):

![Editing /etc/inetsim/inetsim.conf in nano to set dns_default_ip to 10.113.130.93](assets/t4s1.png)

Then I started `INetSim`:

```bash
sudo inetsim
```

![Starting INetSim from the terminal showing active simulated services](assets/t4s2.png)

Next, I opened a separate TryHackMe AttackBox (Ubuntu) to check whether my `INetSim` simulation was working. I checked in the browser by visiting the REMnux IP (`10.113.130.93`) and saw the default `INetSim` HTTP fake mode page:

![Browser showing the default HTML page for INetSim HTTP server fake mode](assets/t4s3.png)

Then I downloaded three files (`second_payload.zip`, `second_payload.ps1`, and `flag.txt`) on the AttackBox using `wget` over HTTPS with `--no-check-certificate`:

![Downloading second_payload.zip from INetSim using wget with --no-check-certificate](assets/t4s4.png)

![Downloading second_payload.ps1 from INetSim using wget with --no-check-certificate](assets/t4s5.png)

![Downloading flag.txt from INetSim using wget with --no-check-certificate](assets/t4s6.png)

I checked the downloaded `flag.txt` (`flag.txt.1`), where I obviously found the flag:

![Terminal output of cat flag.txt.1 with the flag redacted](assets/t4s7.png)

Then I stopped the simulation and looked through the report under `/var/log/inetsim/report/` to see which HTTP methods and URLs were used (`GET` requests for all three URLs), and that was the end of Task 4 with `INetSim`.

![INetSim session report showing GET requests for second_payload.zip, second_payload.ps1, and flag.txt](assets/t4s8.png)

## Task 5 Memory Investigation: Evidence Preprocessing

Moving on to Task 5, I switched over to `/home/ubuntu/Desktop/tasks/Wcry_memory_image` to analyze the `wcry.mem` memory dump using Volatility 3 (`vol3`).

I started by reviewing the core tools and plugins for preprocessing-specifically `windows.pstree.PsTree` (which lists processes in a tree structure), `windows.pslist.PsList` (which shows all active processes), and the Linux `strings` utility (which extracts ASCII strings by default, as well as 16-bit Unicode strings with `-e`, from binary files). While playing around with `vol3` to check the process tree, I accidentally made a small typo in the plugin name (`windows.pslist.PsTree` instead of `windows.pstree.PsTree`), which threw a list of valid plugins back at me:

![Volatility 3 error output after mistyping windows.pslist.PsTree showing available plugins](assets/t5s1.png)

After checking the memory image with `windows.malfind.Malfind` to hunt for injected code, Volatility flagged `csrss.exe` (first) and `winlogon.exe` (second) as processes with suspicious memory regions.

Finally, to find the exact file path of `@WanaDecryptor@.exe`, I ran `vol3` with the `windows.dlllist.DllList` plugin and piped the output into `grep` to filter out the noise:

```bash
vol3 -f wcry.mem windows.dlllist.DllList | grep -i "@WanaDecryptor@.exe"
```

![Volatility 3 dlllist output filtered with grep showing @WanaDecryptor@.exe under PID 740](assets/t5s2.png)

And right there in the output under PID `740`, I got the exact path where the ransomware binary was sitting: `C:\Intel\ivecuqmanpnirkt615\@WanaDecryptor@.exe` (in directory `C:\Intel\ivecuqmanpnirkt615`).
