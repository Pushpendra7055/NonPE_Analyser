# =============================================================================
# SANDBOX  (optional Docker tier: pwsh with hooked iex/Start-Process/WebClient)
# =============================================================================
#
# Only used when Docker is detected AND the analyst enabled sandbox emulation
# for the analysis.  Container rules: no network, read-only rootfs, non-root,
# all capabilities dropped, seccomp, no-new-privileges, CPU/memory/pids/time
# limits, noexec tmpfs, no volume mounts, script passed on stdin, container
# force-removed after every job.  Every capture is a JSON line on stdout.
#
# Hook-not-execute design (research item 19).  Sources: PowerPeeler (Li et al.,
# CCS 2024, arXiv 2406.04027) instruments the PowerShell AST/eval points and
# records each dynamically produced script instead of letting it run;
# PSDecode (MIT) overrides Invoke-Expression and friends to log their input;
# PowerDecode (GPL-3.0) inspired the "iex returns the layer" idea only, no
# code is taken from it.  Invoke-Expression and [ScriptBlock]::Create log the
# code and return an empty stub by default ("sandbox.iex_mode": "log"); the
# pipeline then analyses the captured layer as a child.  "execute" keeps the
# old peel-in-place behaviour as an explicit opt-in.  Start-Process,
# New-Object Net.WebClient, Invoke-WebRequest and Assembly.Load are always
# log-and-stub.
#
# seccomp: the default is Docker's built-in profile ("sandbox.seccomp":
# "docker-default", no --security-opt seccomp flag).  The embedded deny-list
# profile is opt-in with "embedded", or give a path to your own JSON profile.

_SBX_IMAGE = "npa-sandbox-pwsh:1"
_SBX_OFFICE_IMAGE = "npa-sandbox-office:1"
_SBX_CAPTURE_PREFIX = "NPA-CAPTURE:"
_SBX_MAX_OUTPUT = 64 * 1024 * 1024
_sbx_avail_cache: dict[str, tuple[float, bool]] = {}

_SBX_DOCKERFILE = r"""# NonPE Analyser PowerShell sandbox (built by --setup; never has network at run time)
FROM mcr.microsoft.com/powershell:lts-ubuntu-22.04
ENV POWERSHELL_TELEMETRY_OPTOUT=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 POWERSHELL_UPDATECHECK=Off \
    DOTNET_NOLOGO=1 HOME=/tmp TEMP=/tmp TMP=/tmp
COPY NpaHooks.cs hooks.ps1 runner.ps1 /opt/npa/
RUN pwsh -NoLogo -NoProfile -NonInteractive -Command \
    "Add-Type -TypeDefinition (Get-Content -Raw /opt/npa/NpaHooks.cs) -OutputAssembly /opt/npa/NpaHooks.dll -OutputType Library" \
 && chmod -R a+rX /opt/npa
USER 65534:65534
WORKDIR /tmp
ENTRYPOINT ["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", "/opt/npa/runner.ps1"]
"""

_SBX_HOOKS_CS = r"""
using System;
using System.Text;
using System.Management.Automation;

public static class NpaLog {
    const int Max = 1048576;
    static string Esc(string s) {
        if (s == null) return "";
        if (s.Length > Max) s = s.Substring(0, Max);
        var sb = new StringBuilder(s.Length + 16);
        foreach (char c in s) {
            switch (c) {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default: if (c < 0x20) sb.Append("\\u" + ((int)c).ToString("x4")); else sb.Append(c); break;
            }
        }
        return sb.ToString();
    }
    public static void Emit(string t, params string[] kv) {
        var sb = new StringBuilder("NPA-CAPTURE:{\"t\":\"" + Esc(t) + "\"");
        for (int i = 0; i + 1 < kv.Length; i += 2) sb.Append(",\"" + Esc(kv[i]) + "\":\"" + Esc(kv[i + 1]) + "\"");
        sb.Append("}");
        Console.Out.WriteLine(sb.ToString());
        Console.Out.Flush();
    }
}

public static class NpaScriptBlock {
    // PowerPeeler/PSDecode-style hook: record the layer, return a stub unless NPA_IEX_MODE=execute.
    public static ScriptBlock Create(string script) {
        NpaLog.Emit("eval", "code", script);
        return Environment.GetEnvironmentVariable("NPA_IEX_MODE") == "execute" ? ScriptBlock.Create(script) : ScriptBlock.Create("");
    }
}

public static class NpaAssembly {
    public static object Load(byte[] raw) { NpaLog.Emit("payload", "data_b64", Convert.ToBase64String(raw), "via", "Assembly.Load(byte[])"); return null; }
    public static object Load(byte[] raw, byte[] pdb) { return Load(raw); }
    public static object Load(string name) { NpaLog.Emit("object", "call", "Assembly.Load(" + name + ")"); return null; }
    public static object LoadFile(string p) { NpaLog.Emit("object", "call", "Assembly.LoadFile(" + p + ")"); return null; }
    public static object LoadFrom(string p) { NpaLog.Emit("object", "call", "Assembly.LoadFrom(" + p + ")"); return null; }
#pragma warning disable 618
    public static System.Reflection.Assembly LoadWithPartialName(string n) { return System.Reflection.Assembly.LoadWithPartialName(n); }
#pragma warning restore 618
    public static System.Reflection.Assembly GetExecutingAssembly() { return System.Reflection.Assembly.GetExecutingAssembly(); }
    public static System.Reflection.Assembly GetAssembly(Type t) { return System.Reflection.Assembly.GetAssembly(t); }
}

public class NpaWebClient : IDisposable {
    const string Fake = "NPA_FAKE_RESPONSE";
    public System.Net.WebHeaderCollection Headers = new System.Net.WebHeaderCollection();
    public object Proxy; public object Credentials; public bool UseDefaultCredentials; public string BaseAddress = "";
    public Encoding Encoding = Encoding.UTF8;
    static void Url(string u) { NpaLog.Emit("url", "url", u); }
    public string DownloadString(string u) { Url(u); return Fake; }
    public string DownloadString(Uri u) { return DownloadString(u.ToString()); }
    public byte[] DownloadData(string u) { Url(u); return Encoding.ASCII.GetBytes(Fake); }
    public byte[] DownloadData(Uri u) { return DownloadData(u.ToString()); }
    public void DownloadFile(string u, string f) { Url(u); NpaLog.Emit("object", "call", "WebClient.DownloadFile " + u + " -> " + f); }
    public void DownloadFile(Uri u, string f) { DownloadFile(u.ToString(), f); }
    public System.Threading.Tasks.Task<string> DownloadStringTaskAsync(string u) { return System.Threading.Tasks.Task.FromResult(DownloadString(u)); }
    public System.Threading.Tasks.Task<byte[]> DownloadDataTaskAsync(string u) { return System.Threading.Tasks.Task.FromResult(DownloadData(u)); }
    public void DownloadStringAsync(Uri u) { DownloadString(u); }
    public void DownloadFileAsync(Uri u, string f) { DownloadFile(u, f); }
    public string UploadString(string u, string d) { Url(u); NpaLog.Emit("object", "call", "WebClient.UploadString " + u); return ""; }
    public string UploadString(string u, string m, string d) { return UploadString(u, d); }
    public byte[] UploadData(string u, byte[] d) { Url(u); return new byte[0]; }
    public byte[] UploadFile(string u, string f) { Url(u); NpaLog.Emit("object", "call", "WebClient.UploadFile " + f); return new byte[0]; }
    public System.IO.Stream OpenRead(string u) { Url(u); return new System.IO.MemoryStream(Encoding.ASCII.GetBytes(Fake)); }
    public void Dispose() { }
}

public static class NpaProcess {
    static object Run(string c) { NpaLog.Emit("run", "cmd", c.Trim()); return null; }
    public static object Start(string f) { return Run(f); }
    public static object Start(string f, string a) { return Run(f + " " + a); }
    public static object Start(System.Diagnostics.ProcessStartInfo i) { return Run(i.FileName + " " + i.Arguments); }
    public static System.Diagnostics.Process GetCurrentProcess() { return System.Diagnostics.Process.GetCurrentProcess(); }
    public static System.Diagnostics.Process[] GetProcesses() { return new System.Diagnostics.Process[0]; }
    public static System.Diagnostics.Process[] GetProcessesByName(string n) { return new System.Diagnostics.Process[0]; }
}

public static class NpaFile {
    static void W(string p, byte[] b) { NpaLog.Emit("file", "path", p, "data_b64", Convert.ToBase64String(b)); }
    public static void WriteAllBytes(string p, byte[] b) { W(p, b); }
    public static void WriteAllText(string p, string s) { W(p, Encoding.UTF8.GetBytes(s ?? "")); }
    public static void WriteAllText(string p, string s, Encoding e) { W(p, e.GetBytes(s ?? "")); }
    public static void AppendAllText(string p, string s) { W(p, Encoding.UTF8.GetBytes(s ?? "")); }
    public static void WriteAllLines(string p, string[] l) { W(p, Encoding.UTF8.GetBytes(string.Join("\n", l))); }
    public static string ReadAllText(string p) { return System.IO.File.Exists(p) ? System.IO.File.ReadAllText(p) : ""; }
    public static byte[] ReadAllBytes(string p) { return System.IO.File.Exists(p) ? System.IO.File.ReadAllBytes(p) : new byte[0]; }
    public static string[] ReadAllLines(string p) { return System.IO.File.Exists(p) ? System.IO.File.ReadAllLines(p) : new string[0]; }
    public static bool Exists(string p) { return System.IO.File.Exists(p); }
    public static void Delete(string p) { NpaLog.Emit("object", "call", "File.Delete " + p); }
    public static void Copy(string a, string b) { NpaLog.Emit("object", "call", "File.Copy " + a + " -> " + b); }
    public static void Copy(string a, string b, bool o) { Copy(a, b); }
    public static void Move(string a, string b) { NpaLog.Emit("object", "call", "File.Move " + a + " -> " + b); }
}
"""

_SBX_HOOKS_PS1 = r"""# NonPE Analyser sandbox hook profile.  Captures are JSON lines on stdout.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
if (Test-Path /opt/npa/NpaHooks.dll) { Add-Type -Path /opt/npa/NpaHooks.dll }
else { Microsoft.PowerShell.Utility\Add-Type -TypeDefinition (Get-Content -Raw /opt/npa/NpaHooks.cs) }
foreach ($kv in @{ APPDATA = 'C:\Users\user\AppData\Roaming'; LOCALAPPDATA = 'C:\Users\user\AppData\Local';
                   USERPROFILE = 'C:\Users\user'; USERNAME = 'user'; COMPUTERNAME = 'DESKTOP-NPA01';
                   WINDIR = 'C:\Windows'; SystemRoot = 'C:\Windows'; ProgramData = 'C:\ProgramData';
                   PUBLIC = 'C:\Users\Public'; COMSPEC = 'C:\Windows\system32\cmd.exe' }.GetEnumerator()) {
    [Environment]::SetEnvironmentVariable($kv.Key, $kv.Value)
}
function global:__npa_emit([string]$t, $data) {
    $o = [ordered]@{ t = $t }
    foreach ($k in $data.Keys) { $o[$k] = $data[$k] }
    [Console]::Out.WriteLine('NPA-CAPTURE:' + ($o | ConvertTo-Json -Compress -Depth 3))
}
function global:__npa_clip($s) { $x = [string]$s; if ($x.Length -gt 1048576) { $x.Substring(0, 1048576) } else { $x } }
function global:__npa_parse($a) {
    $named = @{}; $pos = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $a.Count; $i++) {
        $v = $a[$i]
        if ($v -is [string] -and $v -match '^-([A-Za-z]+):?$') {
            $k = $Matches[1].ToLower()
            if ($i + 1 -lt $a.Count -and -not ($a[$i + 1] -is [string] -and $a[$i + 1] -match '^-[A-Za-z]+:?$')) { $named[$k] = $a[$i + 1]; $i++ }
            else { $named[$k] = $true }
        } else { [void]$pos.Add($v) }
    }
    @{ named = $named; pos = $pos }
}
function global:__npa_pick($p, [string[]]$names, [int]$posIndex) {
    foreach ($k in $p.named.Keys) { foreach ($n in $names) { if ($n.StartsWith($k)) { return $p.named[$k] } } }
    if ($posIndex -ge 0 -and $p.pos.Count -gt $posIndex) { return $p.pos[$posIndex] }
    $null
}
function global:__npa_file($path, $value) {
    if ($value -is [byte[]]) { $b = $value } else { $b = [Text.Encoding]::UTF8.GetBytes([string](@($value) -join "`n")) }
    __npa_emit 'file' @{ path = [string]$path; data_b64 = [Convert]::ToBase64String($b) }
}
$acc = [psobject].Assembly.GetType('System.Management.Automation.TypeAccelerators')
foreach ($pair in @(@('ScriptBlock', [NpaScriptBlock]), @('Reflection.Assembly', [NpaAssembly]),
                    @('System.Reflection.Assembly', [NpaAssembly]), @('Net.WebClient', [NpaWebClient]),
                    @('System.Net.WebClient', [NpaWebClient]), @('Diagnostics.Process', [NpaProcess]),
                    @('System.Diagnostics.Process', [NpaProcess]), @('IO.File', [NpaFile]), @('System.IO.File', [NpaFile]))) {
    try { [void]$acc::Remove($pair[0]) } catch { }
    try { $acc::Add($pair[0], $pair[1]) } catch { }
}
foreach ($a in 'iex', 'iwr', 'irm', 'curl', 'wget', 'saps', 'start', 'sleep', 'sc', 'ac', 'ni') {
    if (Test-Path "alias:$a") { Remove-Item "alias:$a" -Force -ErrorAction SilentlyContinue }
}
function global:Invoke-Expression {
    $code = if ($args.Count -gt 0) { [string]$args[0] } else { [string](@($input) -join "`n") }
    __npa_emit 'eval' @{ code = (__npa_clip $code) }
    # log-and-stub (PowerPeeler/PSDecode); only NPA_IEX_MODE=execute runs the layer in place
    if ($env:NPA_IEX_MODE -eq 'execute') { . $ExecutionContext.InvokeCommand.NewScriptBlock($code) }
}
Set-Alias -Name iex -Value Invoke-Expression -Scope Global -Force
function global:Start-Process {
    $p = __npa_parse $args
    $f = __npa_pick $p @('filepath') 0; $al = __npa_pick $p @('argumentlist', 'args') 1
    __npa_emit 'run' @{ cmd = ((@([string]$f) + @($al | ForEach-Object { [string]$_ })) -join ' ').Trim() }
}
Set-Alias -Name saps -Value Start-Process -Scope Global -Force
Set-Alias -Name start -Value Start-Process -Scope Global -Force
function global:Start-Sleep { }
Set-Alias -Name sleep -Value Start-Sleep -Scope Global -Force
function global:Invoke-WebRequest {
    $p = __npa_parse $args; $u = __npa_pick $p @('uri') 0
    __npa_emit 'url' @{ url = [string]$u }
    $o = __npa_pick $p @('outfile') -1
    if ($o) { __npa_emit 'object' @{ call = "Invoke-WebRequest $u -OutFile $o" }; return }
    [pscustomobject]@{ StatusCode = 200; StatusDescription = 'OK'; Content = 'NPA_FAKE_RESPONSE';
                       RawContent = 'NPA_FAKE_RESPONSE'; Headers = @{}; Links = @() }
}
function global:Invoke-RestMethod {
    $p = __npa_parse $args; $u = __npa_pick $p @('uri') 0
    __npa_emit 'url' @{ url = [string]$u }
    'NPA_FAKE_RESPONSE'
}
foreach ($n in 'iwr', 'curl', 'wget') { Set-Alias -Name $n -Value Invoke-WebRequest -Scope Global -Force }
Set-Alias -Name irm -Value Invoke-RestMethod -Scope Global -Force
function global:Start-BitsTransfer {
    $p = __npa_parse $args; __npa_emit 'url' @{ url = [string](__npa_pick $p @('source') 0) }
}
function global:__npa_com([string]$progid) {
    $o = [pscustomobject]@{ ProgId = $progid }
    $o | Add-Member ScriptMethod Run { __npa_emit 'run' @{ cmd = [string]$args[0] }; 0 }
    $o | Add-Member ScriptMethod Exec { __npa_emit 'run' @{ cmd = [string]$args[0] }; [pscustomobject]@{ StdOut = [pscustomobject]@{} } }
    $o | Add-Member ScriptMethod ShellExecute { __npa_emit 'run' @{ cmd = ([string]$args[0] + ' ' + [string]$args[1]).Trim() } }
    $o | Add-Member ScriptMethod RegWrite { __npa_emit 'object' @{ call = "RegWrite $($args[0]) = $($args[1])" } }
    $o | Add-Member ScriptMethod Open { __npa_emit 'url' @{ url = [string]$args[1] } }
    $o | Add-Member ScriptMethod Send { }
    $o
}
function global:New-Object {
    $p = __npa_parse $args
    $com = __npa_pick $p @('comobject') -1
    if ($com) { __npa_emit 'object' @{ call = "New-Object -ComObject $com" }; return (__npa_com ([string]$com)) }
    $tn = [string](__npa_pick $p @('typename') 0)
    if ($tn -match '(?i)(^|\.)WebClient$') { __npa_emit 'object' @{ call = "New-Object $tn" }; return [NpaWebClient]::new() }
    if ($tn -match '(?i)Net\.Sockets\.TcpClient$') { __npa_emit 'object' @{ call = "New-Object $tn $((@($p.pos) | Select-Object -Skip 1) -join ' ')" } }
    Microsoft.PowerShell.Utility\New-Object @args
}
function global:Add-Type {
    $p = __npa_parse $args
    $src = __npa_pick $p @('typedefinition', 'memberdefinition') -1
    if ($src) { __npa_emit 'csharp' @{ code = (__npa_clip $src) } }
    else { __npa_emit 'object' @{ call = 'Add-Type ' + (($args | ForEach-Object { [string]$_ }) -join ' ') } }
    try { Microsoft.PowerShell.Utility\Add-Type @args } catch { __npa_emit 'object' @{ call = "Add-Type failed: $_" } }
}
foreach ($cmd in 'Set-Content', 'Add-Content', 'Out-File') {
    $body = {
        $p = __npa_parse $args
        $path = __npa_pick $p @('path', 'literalpath', 'filepath') 0
        $val = __npa_pick $p @('value', 'inputobject') 1
        if ($null -eq $val) { $val = @($input) }
        __npa_file $path $val
    }
    Set-Item -Path "function:global:$cmd" -Value $body
}
Set-Alias -Name sc -Value Set-Content -Scope Global -Force
Set-Alias -Name ac -Value Add-Content -Scope Global -Force
"""

_SBX_RUNNER_PS1 = r"""$ErrorActionPreference = 'Continue'
. /opt/npa/hooks.ps1
$__npa_code = [Console]::In.ReadToEnd()
[Console]::Out.WriteLine('NPA-BEGIN')
try { . $ExecutionContext.InvokeCommand.NewScriptBlock($__npa_code) }
catch { __npa_emit 'error' @{ message = [string]$_ } }
[Console]::Out.WriteLine('NPA-END')
"""

_SBX_OFFICE_DOCKERFILE = r"""# NonPE Analyser LibreOffice render image (optional, opt-in)
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libreoffice-writer libreoffice-calc \
    libreoffice-impress fonts-dejavu-core coreutils && rm -rf /var/lib/apt/lists/*
COPY render.sh /opt/npa/render.sh
ENV HOME=/tmp
USER 65534:65534
WORKDIR /tmp
ENTRYPOINT ["/bin/sh", "/opt/npa/render.sh"]
"""

_SBX_OFFICE_RENDER_SH = r"""#!/bin/sh
# stdin: the document; stdout: base64 of the PDF rendering (macros never run: headless convert only)
EXT="${NPA_EXT:-docx}"
cat > "/tmp/in.$EXT"
soffice --headless --norestore --nologo --nolockcheck -env:UserInstallation=file:///tmp/lo \
  --convert-to pdf --outdir /tmp "/tmp/in.$EXT" >/dev/null 2>&1
[ -f /tmp/in.pdf ] && base64 -w0 /tmp/in.pdf
"""

#: Embedded seccomp profile: allow by default, deny kernel-attack-surface syscalls
#: (combined with --cap-drop ALL, no-new-privileges and a non-root user).
_SBX_SECCOMP_DENY = [
    "acct", "add_key", "bpf", "clock_adjtime", "clock_settime", "create_module", "delete_module",
    "finit_module", "get_kernel_syms", "get_mempolicy", "init_module", "ioperm", "iopl", "kcmp",
    "kexec_file_load", "kexec_load", "keyctl", "lookup_dcookie", "mbind", "mount", "move_pages",
    "name_to_handle_at", "nfsservctl", "open_by_handle_at", "perf_event_open", "personality",
    "pivot_root", "process_vm_readv", "process_vm_writev", "ptrace", "query_module", "quotactl",
    "reboot", "request_key", "set_mempolicy", "setns", "settimeofday", "swapoff", "swapon",
    "_sysctl", "sysfs", "umount", "umount2", "unshare", "uselib", "userfaultfd", "ustat", "vm86",
    "vm86old", "fsopen", "fsmount", "fsconfig", "fspick", "move_mount", "open_tree",
]


def sandbox_seccomp_profile() -> dict:
    """The embedded seccomp profile (JSON-serialisable)."""
    return {"defaultAction": "SCMP_ACT_ALLOW",
            "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_AARCH64"],
            "syscalls": [{"names": list(_SBX_SECCOMP_DENY), "action": "SCMP_ACT_ERRNO", "errnoRet": 1}]}


def _sbx_cfg() -> dict:
    cfg = dict(_DEFAULT_CONFIG.get("sandbox", {}))
    with contextlib.suppress(Exception):
        cfg.update(load_config().get("sandbox", {}) or {})
    return cfg


def _sbx_docker() -> str | None:
    """Path of a working docker CLI (engine running), or None."""
    det = service("detect_tools")
    if det is not None:
        with contextlib.suppress(Exception):
            row = det().get("docker", {})
            if row.get("available"):
                return row.get("path") or shutil.which("docker")
        return None
    return shutil.which("docker")


def _sbx_run_quiet(argv: list[str], timeout: int = 30, stdin: bytes | None = None) -> subprocess.CompletedProcess | None:
    """Run a docker management command (never with sample content)."""
    kw: dict[str, Any] = {"capture_output": True, "timeout": timeout}
    if stdin is None:
        kw["stdin"] = subprocess.DEVNULL
    else:
        kw["input"] = stdin
    if os.name == "nt":
        kw["creationflags"] = 0x08000000
    try:
        return subprocess.run(argv, **kw)
    except (OSError, subprocess.SubprocessError):
        return None


def _sbx_image_present(docker: str, image: str) -> bool:
    r = _sbx_run_quiet([docker, "image", "inspect", "--format", "{{.Id}}", image], timeout=20)
    return bool(r is not None and r.returncode == 0 and r.stdout.strip())


@provide("sandbox_available")
def sandbox_available(office: bool = False) -> bool:
    """True when Docker runs and the sandbox image (or the office image) is built."""
    image = _SBX_OFFICE_IMAGE if office else _SBX_IMAGE
    hit = _sbx_avail_cache.get(image)
    if hit and time.time() - hit[0] < 60:
        return hit[1]
    docker = _sbx_docker()
    ok = bool(docker) and _sbx_image_present(str(docker), image)
    _sbx_avail_cache[image] = (time.time(), ok)
    return ok


def sandbox_command(docker: str, name: str, image: str, seccomp: str | None,
                    cfg: dict | None = None, env: dict[str, str] | None = None) -> list[str]:
    """Build the locked-down ``docker run`` argv (pure function, unit-tested).

    No volume mounts; the job's input arrives on stdin only.
    """
    cfg = cfg or _sbx_cfg()
    mem = max(64, int(cfg.get("memory_mb", 512)))
    cmd = [docker, "run", "--rm", "-i", "--name", name,
           "--network", "none", "--read-only", "--user", "65534:65534",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
    if seccomp:
        cmd += ["--security-opt", f"seccomp={seccomp}"]
    cmd += ["--pids-limit", str(max(16, int(cfg.get("pids", 128)))),
            "--memory", f"{mem}m", "--memory-swap", f"{mem}m",
            "--cpus", str(cfg.get("cpus", 1)),
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "--ipc", "none", "--ulimit", "nofile=256:256",
            "--stop-timeout", "1", "--workdir", "/tmp", "-e", "HOME=/tmp"]
    for k, v in (env or {}).items():
        cmd += ["-e", f"{k}={v}"]
    cmd.append(image)
    return cmd


def _sbx_seccomp_arg(tmpdir: str, cfg: dict | None = None) -> str | None:
    """The ``seccomp=`` value for ``docker run``, or None for Docker's built-in profile.

    ``sandbox.seccomp``: "docker-default" (default; no flag, Docker applies its
    own profile), "embedded" (opt-in: write :func:`sandbox_seccomp_profile`
    into ``tmpdir``) or a path to an existing JSON profile.  An unknown value or
    a missing path falls back to Docker's default rather than to no filtering.
    """
    mode = str((cfg if cfg is not None else _sbx_cfg()).get("seccomp") or "docker-default")
    if mode == "docker-default":
        return None
    if mode != "embedded":
        return str(Path(mode)) if Path(mode).is_file() else None
    path = Path(tmpdir) / "seccomp.json"
    path.write_text(json.dumps(sandbox_seccomp_profile()), encoding="utf-8")
    return str(path)


def _sbx_iex_env(cfg: dict | None = None) -> dict[str, str]:
    """Container env selecting the iex hook mode ("log" default, "execute" opt-in)."""
    mode = str((cfg if cfg is not None else _sbx_cfg()).get("iex_mode") or "log").lower()
    return {"NPA_IEX_MODE": "execute" if mode == "execute" else "log"}


def _sbx_exec(cmd: list[str], stdin: bytes, timeout: float, max_out: int = _SBX_MAX_OUTPUT) -> tuple[bytes, bool]:
    """Run the container, feed stdin, read at most ``max_out`` bytes; (stdout, timed_out)."""
    kw: dict[str, Any] = {"stdin": subprocess.PIPE, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE}
    if os.name == "nt":
        kw["creationflags"] = 0x08000000
    proc = subprocess.Popen(cmd, **kw)
    chunks: list[bytes] = []

    def _reader() -> None:
        total = 0
        with contextlib.suppress(Exception):
            while total < max_out:
                b = proc.stdout.read(65536)
                if not b:
                    break
                chunks.append(b)
                total += len(b)

    def _writer() -> None:
        with contextlib.suppress(Exception):
            proc.stdin.write(stdin)
        with contextlib.suppress(Exception):
            proc.stdin.close()

    def _drain_err() -> None:
        with contextlib.suppress(Exception):
            while proc.stderr.read(65536):
                pass

    threads = [threading.Thread(target=f, daemon=True) for f in (_reader, _writer, _drain_err)]
    for t in threads:
        t.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        with contextlib.suppress(Exception):
            proc.kill()
    threads[0].join(5)
    return b"".join(chunks)[:max_out], timed_out


def _sbx_force_remove(docker: str, name: str) -> None:
    _sbx_run_quiet([docker, "rm", "-f", name], timeout=30)


def sandbox_parse_output(text: str) -> dict:
    """Parse the container's stdout (capture JSON lines + plain output)."""
    res = emu_empty_result()
    res.update({"payloads": [], "sandbox": True})
    csharp_n = 0
    for line in text.splitlines():
        if line in ("NPA-BEGIN", "NPA-END"):
            continue
        if not line.startswith(_SBX_CAPTURE_PREFIX):
            if line.strip() and len(res["output"]) < _EMU_MAX_CAPTURE:
                res["output"].append(line[:4000])
            continue
        try:
            j = json.loads(line[len(_SBX_CAPTURE_PREFIX):])
        except ValueError:
            continue
        t = j.get("t")
        if t == "eval" and j.get("code"):
            res["evals"].append(str(j["code"]))
        elif t == "run" and j.get("cmd"):
            res["runs"].append(str(j["cmd"]))
        elif t == "url" and j.get("url"):
            res["urls"].append(str(j["url"]))
        elif t == "file" and j.get("path"):
            res["files"].append({"path": str(j["path"]), "data_b64": str(j.get("data_b64", ""))})
        elif t == "csharp" and j.get("code"):
            csharp_n += 1
            res["objects"].append(f"Add-Type C# source ({len(str(j['code']))} chars)")
            res["files"].append({"path": f"Add-Type_{csharp_n}.cs",
                                 "data_b64": base64.b64encode(str(j["code"]).encode("utf-8")).decode()})
        elif t == "payload" and j.get("data_b64"):
            res["payloads"].append({"name": f"assembly_load_{len(res['payloads']) + 1}.bin",
                                    "data_b64": str(j["data_b64"]),
                                    "technique": "[Reflection.Assembly]::Load bytes dumped (sandbox)"})
        elif t == "object" and j.get("call"):
            res["objects"].append(str(j["call"])[:600])
        elif t == "error" and j.get("message") and not res["error"]:
            res["error"] = "script error: " + str(j["message"])[:300]
    for k in ("evals", "runs", "urls", "objects"):
        res[k] = _emu_dedupe(res[k])
    res["urls"] = _emu_dedupe(res["urls"] + emu_urls_in(res["runs"]))
    return res


@provide("sandbox_run_ps")
def sandbox_run_ps(text: str, timeout_s: float | None = None) -> dict:
    """Run PowerShell ``text`` in the locked-down container with hooked APIs.

    Returns the js_emulate keys plus ``payloads`` (``[{name, data_b64, technique}]``).
    The container is always force-removed afterwards.
    """
    res = emu_empty_result()
    res.update({"payloads": [], "sandbox": True})
    docker = _sbx_docker()
    if not docker or not sandbox_available():
        res["error"] = "sandbox unavailable (Docker not detected or image not built; run --setup)"
        return res
    cfg = _sbx_cfg()
    timeout = float(timeout_s or cfg.get("timeout_s") or LIMITS["sandbox_timeout_s"])
    name = f"npa-sbx-{uuid.uuid4().hex[:16]}"
    tmpdir = tempfile.mkdtemp(prefix="npa_sbx_")
    t0 = time.monotonic()
    try:
        cmd = sandbox_command(str(docker), name, _SBX_IMAGE, _sbx_seccomp_arg(tmpdir, cfg), cfg,
                              env=_sbx_iex_env(cfg))
        out, timed_out = _sbx_exec(cmd, (text or "").encode("utf-8", "replace"), timeout)
        res = sandbox_parse_output(out.decode("utf-8", "replace"))
        if timed_out:
            res["error"] = f"timeout after {timeout:g}s"
    except (OSError, subprocess.SubprocessError) as exc:
        res["error"] = f"sandbox failure: {type(exc).__name__}: {exc}"[:300]
    finally:
        _sbx_force_remove(str(docker), name)
        shutil.rmtree(tmpdir, ignore_errors=True)
    res["duration_ms"] = int((time.monotonic() - t0) * 1000)
    return res


def _sbx_write_context(root: Path, files: dict[str, str]) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for n, content in files.items():
        (root / n).write_text(content, encoding="utf-8", newline="\n")


@provide("sandbox_build_images")
def sandbox_build_images(include_office: bool | None = None) -> list[dict]:
    """Build the sandbox image(s) with ``docker build`` (setup only, never sample data)."""
    docker = _sbx_docker()
    if not docker:
        return [{"image": _SBX_IMAGE, "status": "skipped", "note": "Docker not detected"}]
    if include_office is None:
        include_office = bool(_sbx_cfg().get("office_image", False))
    jobs = [(_SBX_IMAGE, {"Dockerfile": _SBX_DOCKERFILE, "NpaHooks.cs": _SBX_HOOKS_CS,
                          "hooks.ps1": _SBX_HOOKS_PS1, "runner.ps1": _SBX_RUNNER_PS1})]
    if include_office:
        jobs.append((_SBX_OFFICE_IMAGE, {"Dockerfile": _SBX_OFFICE_DOCKERFILE, "render.sh": _SBX_OFFICE_RENDER_SH}))
    rows = []
    for image, files in jobs:
        tmp = Path(tempfile.mkdtemp(prefix="npa_build_"))
        try:
            _sbx_write_context(tmp, files)
            r = _sbx_run_quiet([str(docker), "build", "-t", image, str(tmp)], timeout=3600)
            ok = r is not None and r.returncode == 0
            note = "" if ok else ((r.stderr or b"").decode("utf-8", "replace")[-400:] if r else "docker build failed")
            rows.append({"image": image, "status": "built" if ok else "failed", "note": note})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    _sbx_avail_cache.clear()
    return rows


@setup_check("sandbox images", priority=80)
def _sbx_setup_check(verbose: bool = True) -> list[dict]:
    """--setup: build the Docker sandbox images when Docker is available."""
    if not _sbx_docker():
        return [{"status": "skipped", "note": "Docker not detected - sandbox tier unavailable"}]
    return [{"status": r["status"], "note": f"{r['image']} {r['note']}".strip()} for r in sandbox_build_images()]


@engine("ps-sandbox", tier="sandbox", langs=("powershell",), priority=50)
def _sbx_engine(ctx: Any, layer: Any) -> list[Child] | None:
    """Run an undecoded PowerShell layer in the Docker sandbox (opt-in only)."""
    if not getattr(ctx.options, "sandbox", False) or not sandbox_available():
        return None
    t0 = time.time()
    res = sandbox_run_ps(layer.text)
    layer.meta["sandbox_run"] = emu_summary_meta(res)
    ctx.audit_event("docker-sandbox", "run", detail=f"evals={len(res['evals'])} runs={len(res['runs'])} "
                    f"urls={len(res['urls'])} payloads={len(res.get('payloads', []))} error={res['error'] or '-'}",
                    duration_ms=int((time.time() - t0) * 1000))
    return emu_children(ctx, layer, res, "docker-sandbox", eval_lang="powershell", sandbox=True, label="sandbox")


@provide("sandbox_render_office")
def sandbox_render_office(data: bytes, ext: str = "docx", timeout_s: float | None = None) -> list[bytes]:
    """Render an Office document to PNG pages via LibreOffice inside the office image.

    The container converts to PDF (no macros run); pages are rasterised by the
    pdfqr ``render_pages`` service.  Returns [] when unavailable.
    """
    docker = _sbx_docker()
    if not docker or not sandbox_available(office=True):
        return []
    name = f"npa-sbx-office-{uuid.uuid4().hex[:12]}"
    tmpdir = tempfile.mkdtemp(prefix="npa_sbx_")
    try:
        cmd = sandbox_command(str(docker), name, _SBX_OFFICE_IMAGE, _sbx_seccomp_arg(tmpdir), _sbx_cfg(),
                              env={"NPA_EXT": re.sub(r"[^a-z0-9]", "", ext.lower())[:6] or "docx"})
        out, _timed_out = _sbx_exec(cmd, data, float(timeout_s or LIMITS["render_timeout_s"]))
    finally:
        _sbx_force_remove(str(docker), name)
        shutil.rmtree(tmpdir, ignore_errors=True)
    try:
        pdf = base64.b64decode(out.strip() or b"")
    except (binascii.Error, ValueError):
        return []
    render = service("render_pages")
    if not pdf.startswith(b"%PDF") or render is None:
        return []
    pngs: list[bytes] = []
    with contextlib.suppress(Exception):
        for page in render(pdf) or []:
            if isinstance(page, dict):
                png = page.get("png") or (base64.b64decode(page["png_b64"]) if page.get("png_b64") else None)
                if png:
                    pngs.append(png)
    return pngs


@extractor("office-render-sandbox", kinds=("ole", "ooxml", "rtf", "flatopc"), priority=90)
def _sbx_render_extractor(ctx: Any, layer: Any) -> list[Child] | None:
    """Opt-in: render Office documents in the sandbox and decode QR codes on the pages."""
    opts = ctx.options
    if not (getattr(opts, "render_office", False) and getattr(opts, "sandbox", False)):
        return None
    if not sandbox_available(office=True):
        layer.notes.append("Office rendering requested but the sandbox office image is not available")
        return None
    ext = {"ole": "doc", "ooxml": "docx", "rtf": "rtf", "flatopc": "xml"}.get(layer.kind, "docx")
    pngs = sandbox_render_office(layer.data, ext)
    reencode, decode, classify = service("reencode_png"), service("decode_barcodes"), service("classify_qr_value")
    for i, png in enumerate(pngs[:20]):
        img_id = f"render_{layer.id}_{i + 1}"
        source = f"LibreOffice render page {i + 1} (sandbox)"
        thumb = png
        with contextlib.suppress(Exception):
            if reencode:
                thumb = reencode(png, max_side=256)
        w = h = 0
        with contextlib.suppress(Exception):
            from PIL import Image
            with Image.open(io.BytesIO(png)) as im:
                w, h = im.size
        ctx.document.setdefault("images", []).append({"id": img_id, "source": source, "width": w, "height": h,
                                                      "png_b64": base64.b64encode(thumb).decode()})
        if decode is None:
            continue
        with contextlib.suppress(Exception):
            for code in decode(png) or []:
                value = str(code.get("value", ""))
                cls = {}
                with contextlib.suppress(Exception):
                    cls = classify(value) if classify else {}
                ctx.document.setdefault("qr", []).append({
                    "image_id": img_id, "bbox": code.get("bbox", [0, 0, 0, 0]), "format": code.get("format", ""),
                    "value": value, "value_defanged": defang(value, "url"), "class": cls.get("class", ""),
                    "traits": cls.get("traits", []), "source": source})
    return None


# --- selftests ---------------------------------------------------------------

@selftest("sandbox: docker run command flags (locked down)", "sandbox")
def _st_sbx_command() -> None:
    cmd = sandbox_command("docker", "npa-sbx-test", _SBX_IMAGE, "/x/seccomp.json",
                          {"cpus": 1, "memory_mb": 512, "pids": 128})
    s = " ".join(cmd)
    for flag in ("run --rm -i", "--network none", "--read-only", "--user 65534:65534", "--cap-drop ALL",
                 "--security-opt no-new-privileges", "--security-opt seccomp=/x/seccomp.json",
                 "--pids-limit 128", "--memory 512m", "--memory-swap 512m", "--cpus 1",
                 "--tmpfs /tmp:rw,noexec,nosuid,size=64m", "--name npa-sbx-test"):
        assert flag in s, flag
    assert cmd[-1] == _SBX_IMAGE
    assert not any(a in ("-v", "--volume", "--mount", "--privileged") for a in cmd)
    prof = sandbox_seccomp_profile()
    assert "ptrace" in prof["syscalls"][0]["names"] and prof["syscalls"][0]["action"] == "SCMP_ACT_ERRNO"
    for needle in ("Invoke-Expression", "Start-Process", "NpaAssembly", "NpaWebClient", "Invoke-WebRequest"):
        assert needle in _SBX_HOOKS_PS1 + _SBX_HOOKS_CS, needle
    assert "FROM mcr.microsoft.com/powershell" in _SBX_DOCKERFILE and "USER 65534:65534" in _SBX_DOCKERFILE


@selftest("sandbox: seccomp defaults to docker-default; embedded profile is opt-in", "sandbox")
def _st_sbx_seccomp_default() -> None:
    tmp = tempfile.mkdtemp(prefix="npa_sbx_st_")
    try:
        assert _sbx_seccomp_arg(tmp, {}) is None
        assert _sbx_seccomp_arg(tmp, {"seccomp": "docker-default"}) is None
        assert _sbx_seccomp_arg(tmp, {"seccomp": str(Path(tmp) / "missing.json")}) is None
        cmd = sandbox_command("docker", "npa-sbx-test", _SBX_IMAGE, _sbx_seccomp_arg(tmp, {}), {"cpus": 1})
        assert not any(a.startswith("seccomp=") for a in cmd) and "no-new-privileges" in cmd
        emb = _sbx_seccomp_arg(tmp, {"seccomp": "embedded"})
        assert emb and json.loads(Path(emb).read_text(encoding="utf-8")) == sandbox_seccomp_profile()
        assert _sbx_seccomp_arg(tmp, {"seccomp": emb}) == str(Path(emb))
        cmd = sandbox_command("docker", "npa-sbx-test", _SBX_IMAGE, emb, {"cpus": 1})
        assert f"seccomp={emb}" in cmd
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@selftest("sandbox: hooks log and stub (iex, ScriptBlock.Create, Start-Process, WebClient)", "sandbox")
def _st_sbx_hooks_stub() -> None:
    ps, cs = _SBX_HOOKS_PS1, _SBX_HOOKS_CS
    iex = ps[ps.index("function global:Invoke-Expression"):ps.index("Set-Alias -Name iex")]
    assert "__npa_emit 'eval'" in iex and "$env:NPA_IEX_MODE -eq 'execute'" in iex
    assert iex.index("__npa_emit") < iex.index("NewScriptBlock")
    sb = cs[cs.index("class NpaScriptBlock"):cs.index("class NpaAssembly")]
    assert 'NpaLog.Emit("eval"' in sb and 'ScriptBlock.Create("")' in sb and "NPA_IEX_MODE" in sb
    sp = ps[ps.index("function global:Start-Process"):ps.index("Set-Alias -Name saps")]
    assert "__npa_emit 'run'" in sp and "Microsoft.PowerShell.Management" not in sp
    no = ps[ps.index("function global:New-Object"):ps.index("function global:Add-Type")]
    assert "[NpaWebClient]::new()" in no and "Net.WebClient" in ps
    assert "return Fake" in cs and "NPA_FAKE_RESPONSE" in cs
    assert _sbx_iex_env({}) == {"NPA_IEX_MODE": "log"}
    assert _sbx_iex_env({"iex_mode": "execute"}) == {"NPA_IEX_MODE": "execute"}
    cmd = sandbox_command("docker", "n", _SBX_IMAGE, None, {"cpus": 1}, env=_sbx_iex_env({}))
    assert "NPA_IEX_MODE=log" in cmd and cmd.index("NPA_IEX_MODE=log") < cmd.index(_SBX_IMAGE)


@selftest("sandbox: run with mocked docker (stdin, parsing, forced rm, children)", "sandbox")
def _st_sbx_run_mocked() -> None:
    enc = base64.b64encode(_carve_build_test_pe(dotnet=True) if "_carve_build_test_pe" in globals() else b"MZ").decode()
    lines = ["NPA-BEGIN", "hello",
             _SBX_CAPTURE_PREFIX + json.dumps({"t": "eval", "code": 'Write-Host "hello"'}),
             _SBX_CAPTURE_PREFIX + json.dumps({"t": "url", "url": "http://example.test/stage2"}),
             _SBX_CAPTURE_PREFIX + json.dumps({"t": "run", "cmd": "cmd.exe /c echo hello"}),
             _SBX_CAPTURE_PREFIX + json.dumps({"t": "payload", "data_b64": enc}),
             _SBX_CAPTURE_PREFIX + "not json", "NPA-END"]
    stdout = ("\n".join(lines) + "\n").encode()
    calls: list[list[str]] = []
    fed: list[bytes] = []

    class _FakePopen:
        def __init__(self, argv: list[str], **kw: Any) -> None:
            calls.append(list(argv))
            self.stdin = self
            self.stdout = io.BytesIO(stdout)
            self.stderr = io.BytesIO(b"")
            self.returncode = 0

        def write(self, b: bytes) -> None:
            fed.append(b)

        def close(self) -> None:
            return None

        def wait(self, timeout: float | None = None) -> int:
            return 0

        def kill(self) -> None:
            return None

    def _fake_run(argv: list[str], **kw: Any) -> subprocess.CompletedProcess:
        calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, b"sha256:abc", b"")

    g = globals()
    saved = (subprocess.Popen, subprocess.run, g["_sbx_docker"])
    subprocess.Popen, subprocess.run = _FakePopen, _fake_run  # type: ignore[misc,assignment]
    g["_sbx_docker"] = lambda: "docker"
    _sbx_avail_cache.clear()
    try:
        assert sandbox_available() is True
        res = sandbox_run_ps("iex 'Write-Host hello'")
        assert fed == [b"iex 'Write-Host hello'"], fed
        run_cmd = next(c for c in calls if c[1] == "run")
        assert "--network" in run_cmd and run_cmd[run_cmd.index("--network") + 1] == "none"
        name = run_cmd[run_cmd.index("--name") + 1]
        assert ["docker", "rm", "-f", name] in calls, calls
        assert res["evals"] == ['Write-Host "hello"'] and res["runs"] == ["cmd.exe /c echo hello"]
        assert res["urls"] == ["http://example.test/stage2"] and res["output"] == ["hello"]
        assert len(res["payloads"]) == 1 and res["error"] is None
        ctx = AnalysisContext(b"iex 'Write-Host hello'", "a.ps1", AnalysisOptions(sandbox=True))
        try:
            layer = ctx.add_layer(b"iex 'Write-Host hello'")
            layer.kind, layer.lang = "script", "powershell"
            kids = _sbx_engine(ctx, layer) or []
            assert kids and all(k.sandbox for k in kids)
            assert any(k.lang == "powershell" and b"Write-Host" in k.data for k in kids)
            assert any(k.is_payload for k in kids)
            assert any(i.value == "http://example.test/stage2" for i in ctx.iocs.values())
        finally:
            ctx.cleanup()
        ctx2 = AnalysisContext(b"x", "b.ps1", AnalysisOptions(sandbox=False))
        try:
            lyr = ctx2.add_layer(b"x")
            lyr.lang = "powershell"
            assert _sbx_engine(ctx2, lyr) is None
        finally:
            ctx2.cleanup()
    finally:
        subprocess.Popen, subprocess.run = saved[0], saved[1]  # type: ignore[misc,assignment]
        g["_sbx_docker"] = saved[2]
        _sbx_avail_cache.clear()


@selftest("sandbox: unavailable without docker", "sandbox")
def _st_sbx_unavailable() -> None:
    g = globals()
    saved = g["_sbx_docker"]
    g["_sbx_docker"] = lambda: None
    _sbx_avail_cache.clear()
    try:
        assert sandbox_available() is False
        res = sandbox_run_ps("Write-Host 'hello'")
        assert res["error"] and "unavailable" in res["error"] and res["runs"] == []
        assert sandbox_render_office(b"PK") == []
        assert sandbox_build_images()[0]["status"] == "skipped"
    finally:
        g["_sbx_docker"] = saved
        _sbx_avail_cache.clear()
