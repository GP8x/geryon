# The Windows set

Real Windows system files for the PE loader's checks, copied from your own Windows installs.
Nothing is downloaded and nothing goes into git: the files go in `<corpus>/windows/`
(`~/geryon-corpus/windows/` by default), and `tools/corpus/build.py` takes each one that's there
into the corpus's `winpe` family (`[winpe]` in `corpus.toml`). A file that isn't there is skipped,
so any part of the set will do. Every family file joins the import, reopen and analysis checks;
the big ones marked below are imported and reopened only.

| Where on Windows | Copy to `windows/` | What it exercises |
|---|---|---|
| `C:\Windows\System32\ntdll.dll` | `x64/System32/` | thousands of exports, syscall stubs, CFG |
| `C:\Windows\System32\kernel32.dll` | `x64/System32/` | forwarders, API-set imports |
| `C:\Windows\System32\KernelBase.dll` | `x64/System32/` | exports, load config |
| `C:\Windows\System32\user32.dll` | `x64/System32/` | delay imports, resources |
| `C:\Windows\System32\advapi32.dll` | `x64/System32/` | API-set forwarders |
| `C:\Windows\System32\combase.dll` | `x64/System32/` | a large C++ DLL, CFG tables |
| `C:\Windows\System32\msvcrt.dll` | `x64/System32/` | the old CRT |
| `C:\Windows\System32\ucrtbase.dll` | `x64/System32/` | the universal CRT |
| `C:\Windows\System32\vcruntime140.dll` | `x64/System32/` | MSVC's exception data (if present) |
| `C:\Windows\System32\ws2_32.dll` | `x64/System32/` | ordinal exports |
| `C:\Windows\System32\bcrypt.dll` | `x64/System32/` | exports, load config |
| `C:\Windows\System32\dbghelp.dll` | `x64/System32/` | exception directory, resources |
| `C:\Windows\System32\apisetschema.dll` | `x64/System32/` | the `.apiset` section |
| `C:\Windows\System32\wevtsvc.dll` | `x64/System32/` | WEVT_TEMPLATE resources |
| `C:\Windows\System32\notepad.exe` | `x64/System32/` | a GUI app: resources, manifest |
| `C:\Windows\System32\cmd.exe` | `x64/System32/` | a console app |
| `C:\Windows\explorer.exe` | `x64/Windows/` | an embedded Authenticode signature |
| `C:\Windows\System32\shell32.dll` | `x64/System32/` | huge resources (import only) |
| `C:\Windows\System32\drivers\null.sys` | `x64/drivers/` | a kernel driver |
| `C:\Windows\System32\drivers\beep.sys` | `x64/drivers/` | a kernel driver |
| `C:\Windows\System32\en-US\kernel32.dll.mui` | `x64/en-US/` | a MUI resource DLL |
| `C:\Windows\System32\en-US\cmd.exe.mui` | `x64/en-US/` | a MUI resource DLL |
| `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\mscorlib.dll` | `x64/Framework64/` | a real .NET assembly |
| `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.dll` | `x64/Framework64/` | an IL-only assembly |
| `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clr.dll` | `x64/Framework64/` | the native CLR (import only) |
| `C:\Windows\SysWOW64\ntdll.dll` | `x86/SysWOW64/` | 32-bit exports |
| `C:\Windows\SysWOW64\kernel32.dll` | `x86/SysWOW64/` | 32-bit forwarders, SafeSEH |
| `C:\Windows\SysWOW64\user32.dll` | `x86/SysWOW64/` | 32-bit resources |
| `C:\Windows\SysWOW64\msvcrt.dll` | `x86/SysWOW64/` | the 32-bit CRT |
| `C:\Windows\SysWOW64\cmd.exe` | `x86/SysWOW64/` | a 32-bit console app |
| `C:\Windows\SysWOW64\notepad.exe` | `x86/SysWOW64/` | a 32-bit GUI app |

From Windows 11 on ARM64, if you have it:

| Where on Windows | Copy to `windows/` | What it exercises |
|---|---|---|
| `C:\Windows\System32\ntdll.dll` | `arm64/System32/` | ARM64 |
| `C:\Windows\System32\kernel32.dll` | `arm64/System32/` | ARM64X: native and ARM64EC code in one file |
| `C:\Windows\System32\user32.dll` | `arm64/System32/` | ARM64X |
| `C:\Windows\System32\notepad.exe` | `arm64/System32/` | an ARM64 GUI app |
| `C:\Windows\SyChpe32\kernel32.dll` | `arm64/SyChpe32/` | x86 CHPE (older ARM64 builds have the folder) |

In PowerShell, this copies whichever of them a machine has into a `geryon-windows` folder on the
desktop, laid out as above, ready to move to `~/geryon-corpus/windows/`:

```powershell
$out = "$env:USERPROFILE\Desktop\geryon-windows"
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "x64" }
$files = @{
  "System32" = "ntdll.dll kernel32.dll KernelBase.dll user32.dll advapi32.dll combase.dll msvcrt.dll ucrtbase.dll vcruntime140.dll ws2_32.dll bcrypt.dll dbghelp.dll apisetschema.dll wevtsvc.dll notepad.exe cmd.exe shell32.dll"
  "drivers" = "null.sys beep.sys"
  "en-US" = "kernel32.dll.mui cmd.exe.mui"
}
$from = @{ "System32" = "C:\Windows\System32"; "drivers" = "C:\Windows\System32\drivers"; "en-US" = "C:\Windows\System32\en-US" }
foreach ($dir in $files.Keys) {
  New-Item -ItemType Directory -Force "$out\$arch\$dir" | Out-Null
  foreach ($f in $files[$dir].Split(" ")) { Copy-Item "$($from[$dir])\$f" "$out\$arch\$dir\" -ErrorAction SilentlyContinue }
}
New-Item -ItemType Directory -Force "$out\$arch\Windows", "$out\$arch\Framework64", "$out\x86\SysWOW64" | Out-Null
Copy-Item "C:\Windows\explorer.exe" "$out\$arch\Windows\" -ErrorAction SilentlyContinue
foreach ($f in "mscorlib.dll", "System.dll", "clr.dll") {
  Copy-Item "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\$f" "$out\$arch\Framework64\" -ErrorAction SilentlyContinue
}
foreach ($f in "ntdll.dll", "kernel32.dll", "user32.dll", "msvcrt.dll", "cmd.exe", "notepad.exe") {
  Copy-Item "C:\Windows\SysWOW64\$f" "$out\x86\SysWOW64\" -ErrorAction SilentlyContinue
}
if ($arch -eq "arm64" -and (Test-Path "C:\Windows\SyChpe32\kernel32.dll")) {
  New-Item -ItemType Directory -Force "$out\arm64\SyChpe32" | Out-Null
  Copy-Item "C:\Windows\SyChpe32\kernel32.dll" "$out\arm64\SyChpe32\"
}
```

On an ARM64 machine, what the script copies from System32, Windows and Framework64 goes under
`arm64/`: the family names each file by the folder it's in.
