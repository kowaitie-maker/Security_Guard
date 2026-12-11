using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using SecurityGuard.Common;
using SecurityGuard.UI;

namespace SecurityGuard.Parent
{
    /// <summary>
    /// Parent-side storage under %LOCALAPPDATA%\SecurityGuard-Parent:
    ///   identity.dat  — this app's RSA key pair, encrypted with DPAPI for the current Windows user
    ///   devices.json  — paired devices (name, address, pinned certificate hash; no secrets)
    /// </summary>
    public class ParentStore
    {
        /// <summary>SECURITYGUARD_PARENT_DIR redirects the folder (tests only).</summary>
        public static readonly string Dir = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("SECURITYGUARD_PARENT_DIR"))
            ? Environment.GetEnvironmentVariable("SECURITYGUARD_PARENT_DIR")
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecurityGuard-Parent");
        static string IdentityPath { get { return Path.Combine(Dir, "identity.dat"); } }
        static string DevicesPath { get { return Path.Combine(Dir, "devices.json"); } }
        readonly object _sync = new object();
        List<StoredDevice> _devices;

        public ParentIdentity Identity { get; private set; }

        public bool HasIdentity { get { return File.Exists(IdentityPath); } }

        public void LoadIdentity()
        {
            Identity = ParentIdentity.Load(IdentityPath);
        }

        public void CreateIdentity(string name)
        {
            Directory.CreateDirectory(Dir);
            var id = ParentIdentity.Create(name);
            id.Save(IdentityPath);
            Identity = id;
            Log.Info("Parent", "أُنشئت هوية جديدة لتطبيق ولي الأمر (البصمة " + id.Fingerprint + ").");
        }

        public List<StoredDevice> Devices
        {
            get
            {
                lock (_sync)
                {
                    if (_devices == null)
                    {
                        try { _devices = File.Exists(DevicesPath) ? Json.Deserialize<List<StoredDevice>>(File.ReadAllText(DevicesPath, Encoding.UTF8)) : null; }
                        catch (Exception ex) { Log.Warn("Parent", "devices", "تعذّر قراءة قائمة الأجهزة؛ ستبدأ قائمة فارغة.", ex); }
                        if (_devices == null) _devices = new List<StoredDevice>();
                    }
                    return _devices.ToList();
                }
            }
        }

        public void Upsert(StoredDevice d)
        {
            lock (_sync)
            {
                var list = Devices;
                list.RemoveAll(x => x.DeviceId == d.DeviceId);
                list.Add(d);
                _devices = list;
                Save();
            }
        }

        public void Remove(string deviceId)
        {
            lock (_sync)
            {
                var list = Devices;
                list.RemoveAll(x => x.DeviceId == deviceId);
                _devices = list;
                Save();
            }
        }

        /// <summary>Called after every successful remote call (last contact / confirmed revision).</summary>
        public void Touch(StoredDevice d)
        {
            lock (_sync)
            {
                var list = Devices;
                int i = list.FindIndex(x => x.DeviceId == d.DeviceId);
                if (i < 0) return;
                list[i] = d;
                _devices = list;
                Save();
            }
        }

        void Save()
        {
            Directory.CreateDirectory(Dir);
            string tmp = DevicesPath + ".tmp";
            File.WriteAllText(tmp, Json.Pretty(Json.Serialize(_devices)), new UTF8Encoding(false));
            if (File.Exists(DevicesPath)) File.Replace(tmp, DevicesPath, null);
            else File.Move(tmp, DevicesPath);
        }
    }
}
