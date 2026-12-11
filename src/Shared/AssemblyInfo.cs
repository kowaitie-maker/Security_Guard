using System.Reflection;
using System.Runtime.Versioning;

// Declares the target framework so the CLR uses modern defaults (TLS, crypto, AppContext switches)
// even though the projects are compiled with the in-box csc.exe without an SDK project file.
[assembly: TargetFramework(".NETFramework,Version=v4.8", FrameworkDisplayName = ".NET Framework 4.8")]
[assembly: AssemblyCompany("Security Guard")]
[assembly: AssemblyProduct("حارس الأمن — Security Guard")]
[assembly: AssemblyCopyright("Security Guard")]
[assembly: AssemblyVersion("1.0.2.0")]
[assembly: AssemblyFileVersion("1.0.2.0")]
[assembly: AssemblyInformationalVersion("1.0.2")]