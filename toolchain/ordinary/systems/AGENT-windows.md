# Does Proven R10 work in WSL 2 on this Windows PC?

You are a coding agent on a Windows PC, and your user gave you this folder. Find out whether a person with Windows can use Proven in WSL 2, and bring back a report. Talk to your user in their language.

Proven is an experimental API framework for coding agents. Its SDK is a program for Linux x86-64 with AVX2 ([public guide](https://provenapi.org/start.md)). The whole trial below passed in WSL 2 on a hosted Windows Server 2025 in about 30 minutes. It also passed on a Windows 11 PC that already had WSL, in about 20 minutes. Find out what a person meets on this PC. "It does not work, because …" is as useful as "it works".

## Rules

1. **Ask first.** One question at the start is enough. Name the download (about 3 GB with Ubuntu), the disk (up to 35 GB on the system drive, which lost 32 GB during the trial on that PC), the time (about 45 minutes) and a possible restart if WSL is not installed. Everything stays in one Linux distribution of its own, which you offer to remove at the end.
2. **A refusal or a crash of Proven is a result.** Write it down. Don't change the scripts, the SDK or its checks to get past it.
3. **Leave other distributions alone.** Never unregister one that you did not create.
4. **Send nothing, and no private data.** The outcome is one ZIP file for your user. The scripts record nothing about Windows itself. Check what you write in the notes: no user name, no computer name, no path of the user.

## 1. Look at the PC

Run the commands in PowerShell.

```powershell
Get-CimInstance Win32_OperatingSystem | Select-Object Caption, BuildNumber, OSArchitecture
Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors
[math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
[math]::Round((Get-PSDrive C).Free / 1GB)
wsl --version
wsl --list --verbose
```

You need an x64 processor with AVX2 (Intel has it since 2013, AMD since 2015, some cheap models later), 35 GB of free disk and, for the full proof, 16 GB of memory, because WSL takes half of it. On an ARM64 PC WSL runs ARM Linux, so stop: Proven cannot run there.

If `wsl --version` fails, WSL is missing or old. `wsl --install --no-distribution` in an administrator PowerShell installs it and may need a restart. `wsl --update` brings an old one up to date. Ask before either.

## 2. Make a separate Ubuntu

Run this in the folder of this file. `wsl` starts in the same folder, so `linux/…` is found.

```powershell
wsl --install Ubuntu-24.04 --name proven-test --no-launch
wsl -d proven-test -u root -- bash linux/setup.sh
wsl -d proven-test -u tester --cd /home/tester -- bash kit/run.sh check
```

The setup copies the folder `linux` into the Linux home directory, and everything runs there and not on the Windows drive. `CHECK OK` means that the processor, the commands, 26 GB of free disk and port 8080 are there. It does not look at the memory, and inside WSL it sees the virtual disk and not the free space of the Windows drive. Otherwise each `MISSING:` line names what is wrong. If `--name` is unknown, update WSL. If that is not possible, use the name `Ubuntu-24.04`, but only if no distribution has that name yet.

## 3. Run the trial

It downloads and installs the signed SDK, previews APIs that nobody reviewed, makes a mistake and repairs it, waits for a full proof, and builds the program.

```powershell
wsl -d proven-test -u tester --cd /home/tester -- env PATIENCE=2 bash kit/run.sh all
```

It took about half an hour on the hosted machine. Run it with your tool's own background option and keep that `wsl` command alive. WSL can stop a distribution when no `wsl` command runs, even if a program still works inside it. The output ends with `PACKED`.

## 4. Look at it from Windows

A person wants to see the answer in the browser of Windows. Start this in the background as well and wait for `READY`:

```powershell
wsl -d proven-test -u tester --cd /home/tester -- bash kit/run.sh serve
```

Then, in a second PowerShell:

```powershell
curl.exe -i http://127.0.0.1:8080/hello
curl.exe -i http://localhost:8080/hello
wsl -d proven-test -u tester --cd /home/tester -- bash kit/run.sh stop
```

Expect `{"message":"Hello, world!"}`. Note which of the two addresses answered.

## 5. Bring back the report

Pack what there is, which also writes the empty notes. Fill them in, pack once more and copy the archive next to this file:

```powershell
wsl -d proven-test -u tester --cd /home/tester -- bash kit/run.sh report
wsl -d proven-test -u tester -- cp /home/tester/proven-test/NOTES.md NOTES.md
# fill in NOTES.md
wsl -d proven-test -u tester -- cp NOTES.md /home/tester/proven-test/NOTES.md
wsl -d proven-test -u tester --cd /home/tester -- bash kit/run.sh report
wsl -d proven-test -u tester -- cp /home/tester/proven-test/proven-report.zip proven-windows-report.zip
```

If the distribution never started, fill in `linux/NOTES.template.md` with the output of steps 1 and 2 and hand over that file. Then tell your user in three or four sentences whether it works, how fast it was, what they had to do first, and where the file is. They pass it on to the maintainer.

## 6. Clean up

Ask, then remove only the distribution you made: `wsl --unregister proven-test`. It deletes everything inside it.
