# Edrtest Architecture & System Design

This document details the internal architecture, component interactions, and execution lifecycle of the **Edrtest** framework.

---

## 1. System Architecture Diagram

```mermaid
flowchart TD
    User([User CLI / CI Pipeline]) --> CLI[CLI Parser & Validator\nedr_tester.py]
    
    subgraph Initialization & Discovery
        CLI --> Resolver[Zero-Config Path Resolver]
        Resolver -->|Found| Ready[Environment Ready]
        Resolver -->|Missing| AutoBoot[Auto-Bootstrap Engine\ninstall_atomic_red_team]
        AutoBoot -->|PowerShell IWR| GH[Red Canary GitHub Releases]
        GH -->|Deploy| LocalRoot[Root Directory\n./atomics\n./invoke-atomicredteam]
        LocalRoot --> Ready
    end

    subgraph CTI & Targeting
        Ready --> ModeSelect{Targeting Mode?}
        ModeSelect -->|--group| CTI[MITRE STIX 2.0 Engine\nmitre_helper.py]
        ModeSelect -->|--tactic| TacticFilter[Tactic Classifier\nwindows-index.csv]
        ModeSelect -->|-t| SingleTech[Technique Selector]
        ModeSelect -->|--all| AllTech[340+ Technique Enumerator]
        CTI --> BatchQueue[Atomic Execution Queue]
        TacticFilter --> BatchQueue
        SingleTech --> BatchQueue
        AllTech --> BatchQueue
    end

    subgraph Safety & Pre-Filter
        BatchQueue --> SafetyGate[Safety Guard\nT1529 Reboot Exclusion]
        SafetyGate --> CommandBuilder[PowerShell Script Synthesizer\nbuild_ps_command]
    end

    subgraph Execution Dispatcher
        CommandBuilder --> TargetCheck{Execution Target}
        TargetCheck -->|--local| LocalExec[PowerShell Process Runner\nsubprocess.run + Timeout Watchdog]
        TargetCheck -->|--remote| RemoteExec[WinRM Protocol Runner\npywinrm NTLM Session]
    end

    subgraph Lifecycle & Interception
        LocalExec --> HostExecution[Target Endpoint\nInvoke-AtomicTest]
        RemoteExec --> HostExecution
        HostExecution --> PostCleanup[Guaranteed Auto-Cleanup\nfinally: Invoke-AtomicTest -Cleanup]
        PostCleanup --> Interception[EDR Block Analyzer\ncheck_edr_block]
        Interception -->|Exit Code / Signatures| ResultClassifier{Blocked or Clean?}
        ResultClassifier -->|Blocked| DefSuccess[Defense Success\nRecord & Continue]
        ResultClassifier -->|Clean| PassRecord[Executed Cleanly]
    end

    subgraph Metrics & Reporting
        DefSuccess --> Aggregator[Summary Metrics Aggregator]
        PassRecord --> Aggregator
        Aggregator --> ConsoleSummary[Console Dashboard]
        Aggregator --> CSVReport[CSV Telemetry Log]
    end
```

---

## 2. Component Breakdown

### 2.1 CLI Parser & Command Dispatcher (`edr_tester.py`)
- Built with standard Python `argparse` with strict validation.
- Normalizes input arguments across:
  - Technique identifiers: Accepts comma-separated (`-t T1082,T1033`) or space-separated (`-t T1082 T1033`).
  - Tactile filters: Maps friendly tactic names (e.g. `discovery`, `credential-access`) to MITRE matrix keys.
  - Threat group identifiers: Resolves threat actors by proper name (`APT29`), common alias (`Cozy Bear`, `Nobelium`), or STIX ID (`G0016`).

### 2.2 Zero-Config Path Resolver & Auto-Bootstrap Engine
- **Priority Resolution:**
  1. Root folder relative paths: `.\atomics` and `.\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1`.
  2. Legacy / local paths: `D:\tools\redteam\...` and `C:\AtomicRedTeam\...`.
- **Automatic First-Run Bootstrap:**
  When a cloned repository does not detect the library, `ensure_atomic_red_team()` invokes the official Red Canary installer script in PowerShell via TLS 1.2 download. The script downloads:
  - `invoke-atomicredteam` module source.
  - The entire `atomics` technique repository.
  - The required `powershell-yaml` parsing module.
- All files are placed directly in the repository root without polluting system global directories.

### 2.3 MITRE STIX 2.0 Threat Intelligence Layer (`mitre_helper.py`)
- Powered by `mitreattack-python` to query local STIX 2.0 bundles (`enterprise-attack.json`).
- If STIX data is missing from `./stix`, it downloads the latest Enterprise matrix bundle from MITRE CTI directly via HTTPS.
- Resolves actor profiles by traversing ATT&CK relationship objects (`uses` relationships between `intrusion-set` and `attack-pattern`).
- Computes coverage overlap between actor techniques and locally available atomic tests.

### 2.4 Command Synthesizer (`build_ps_command`)
- Generates dynamic PowerShell execution payloads.
- Applies standard security bypass parameters:
  ```powershell
  $ProgressPreference = 'SilentlyContinue'
  Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force
  Import-Module '{module_path}' -Force
  $PSDefaultParameterValues['Invoke-AtomicTest:PathToAtomicsFolder'] = '{atomics_path}'
  ```
- Synthesizes the core test execution wrapped in a structural `try ... finally` block ensuring post-test cleanup runs regardless of script exceptions, EDR termination, or syntax errors.

---

## 3. EDR Interception & Resilience Engine

A primary flaw of basic test runners is aborting when an endpoint security product blocks an atomic test. Edrtest treats an EDR block not as a runtime failure, but as a **successful defensive intervention**.

### 3.1 Detection Mechanism (`check_edr_block`)
The engine inspects three telemetry surfaces for every executed atomic test:

1. **Standard Output & Standard Error Pattern Matching:**
   Scans output streams for definitive security vendor indicators:
   - `access is denied`
   - `file contains a virus`
   - `potentially unwanted software`
   - `blocked by group policy`
   - `blocked by your administrator`
   - `blocked by app control` / `prevented by app control`
   - `windows defender has blocked`
   - `operation was blocked`
   - `a required privilege is not held`
   - `unauthorizedaccess`

2. **Windows Security Exit Codes:**
   | Exit Code | Windows Error Constant | Description |
   | :--- | :--- | :--- |
   | `5` | `ERROR_ACCESS_DENIED` | Process denied handle, token, or file access by security policy or kernel filter driver. |
   | `225` | `ERROR_VIRUS_INFECTED` | Operation stopped because file contains malware / virus (Windows Defender). |
   | `1260` | `ERROR_KM_DRIVER_BLOCKED` | Program blocked by Group Policy, AppLocker, or Windows Defender Application Control (WDAC). |
   | `-1073741819` / `3221225477` | `STATUS_ACCESS_VIOLATION` | Process crashed or killed abruptly by EDR injection hook. |

3. **Subprocess Watchdog Timers:**
   - GUI commands (e.g. `mstsc.exe`, `wmic` interactive mode, `calc.exe`) run headlessly in automated environments and can hang indefinitely.
   - The watchdog enforces a strict execution window (`--timeout`, default 25 seconds). If exceeded, it terminates the process tree and triggers an emergency cleanup sweep.

---

## 4. Lifecycle & Guaranteed Auto-Cleanup

Security testing on endpoints must never leave persistent artifacts that compromise operational hygiene.

### 4.1 Native PowerShell `try ... finally` Structure
Every atomic command synthesized by `build_ps_command` adheres to this structure:

```powershell
try {
    Invoke-AtomicTest T1003.002 -PathToAtomicsFolder '.\atomics' -TestNumbers 1 -Force -TimeoutSeconds 25
} finally {
    Write-Host "`n[*] Auto-cleaning up test artifacts for T1003.002..."
    Invoke-AtomicTest T1003.002 -PathToAtomicsFolder '.\atomics' -TestNumbers 1 -Cleanup -Force -TimeoutSeconds 25 -ErrorAction SilentlyContinue
    Write-Host "[+] Cleanup completed for T1003.002`n"
}
```

### 4.2 Why This Architecture is Robust:
1. **Uninterrupted by Script Exceptions:** Even if `Invoke-AtomicTest` encounters a terminating error, PowerShell runtime semantics guarantee the `finally` block executes before the process terminates.
2. **Identical Across Remote WinRM:** Because cleanup is compiled directly into the script payload, remote hosts execute cleanup in the same remote session without requiring extra network round-trips.
3. **Emergency Fallback on Subprocess Timeout:** If the Python runtime kills the PowerShell process before it completes, Python spawns a dedicated, isolated cleanup command to wipe remaining artifacts.

---

## 5. Security & Safety Gates

- **Disruptive Command Filtering:**
  Techniques that shut down or reboot endpoints (`T1529`) are automatically omitted during batch execution (`--all`, `--tactic`, `--group`) unless `--include-reboot` is explicitly passed.
- **Process Scope Execution Policy:**
  Execution policies are set with `-Scope Process -Force` to avoid modifying system-wide registry configurations (`LocalMachine` or `CurrentUser`).

---

## 6. Google Research Harness² Recursive Agent Harnessing (`harness2/`)

Edrtest integrates **[Google Research Harness²](https://github.com/google-research/harness2)** (`arXiv:2610.14224`) to optimize the execution harness around the agent across unseen MITRE ATT&CK techniques while keeping model weights fixed.

### 6.1 Two-Level Recursive Loop
- **Task-Level Recursion (`harness2/core/recursion.py`):**
  Executes $R = 4k$ rollouts and $P = 3k$ improver calls per ATT&CK technique in either `parallel` (`agg`) or `sequential` (`seq`) mode:
  1. **Base Rollouts (`base1..base(k+1)`):** Runs `scripts/edr_probe.py` from `base_harness/`, verifying baseline PowerShell `Invoke-AtomicTest` synthesis and `-Scope Process` safety gates (`2/4` practitioner checks).
  2. **Invariant Stage (`inv1..invk`):** Proposes and probes edits to `scripts/edr_probe.py` and `guardrails.md` to verify all five Windows security termination codes (`5`, `225`, `1260`, `-1073741819`, `3221225477`) and AMSI/Defender/AppControl block signatures (`3/4` practitioner checks).
  3. **Domain & Compose Stages (`dom1..domk`, `agg1..aggk`, `c1..ck`):** Aligns atomic Windows executors with MITRE ATT&CK STIX 2.0 data components and tactic event channels (`Security:4688`, `Sysmon:1/3/10/12/13`, `PowerShell:4104`) and registers `skills/edr_telemetry_audit/SKILL.md` (`4/4` practitioner checks).
- **Harnessing-Level Recursion (`harness2/core/library.py`):**
  Persists adopted harnesses and evidence-backed lessons (`EXPERIENCE.md`) partitioned by MITRE ATT&CK tactic domain (`discovery`, `execution`, `persistence`, `credential-access`, etc.), strictly verified against grader verdict leakage via `context.assert_tree_has_no_grader_verdicts`.

