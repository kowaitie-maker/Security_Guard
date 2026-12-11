using System;
using System.Collections.Generic;
using System.Text;
using System.Web.Script.Serialization;

namespace SecurityGuard.Common
{
    /// <summary>Thin wrapper over the in-box JavaScriptSerializer (no third-party dependency).</summary>
    public static class Json
    {
        static JavaScriptSerializer Create()
        {
            var s = new JavaScriptSerializer();
            s.MaxJsonLength = int.MaxValue;
            s.RecursionLimit = 64;
            return s;
        }

        public static string Serialize(object o)
        {
            return Create().Serialize(o);
        }

        public static T Deserialize<T>(string json)
        {
            if (string.IsNullOrWhiteSpace(json)) return default(T);
            return Create().Deserialize<T>(json);
        }

        public static object DeserializeObject(string json)
        {
            return Create().DeserializeObject(json);
        }

        /// <summary>Deep copy through JSON (used for settings snapshots).</summary>
        public static T Clone<T>(T o)
        {
            if (o == null) return default(T);
            return Deserialize<T>(Serialize(o));
        }

        /// <summary>Indents compact JSON for human-readable export files.</summary>
        public static string Pretty(string json)
        {
            if (json == null) return null;
            var sb = new StringBuilder(json.Length * 2);
            int indent = 0;
            bool inString = false;
            for (int i = 0; i < json.Length; i++)
            {
                char c = json[i];
                if (inString)
                {
                    sb.Append(c);
                    if (c == '\\' && i + 1 < json.Length) { sb.Append(json[++i]); continue; }
                    if (c == '"') inString = false;
                    continue;
                }
                switch (c)
                {
                    case '"': inString = true; sb.Append(c); break;
                    case '{':
                    case '[':
                        sb.Append(c);
                        if (i + 1 < json.Length && (json[i + 1] == '}' || json[i + 1] == ']')) { sb.Append(json[++i]); break; }
                        indent++; NewLine(sb, indent); break;
                    case '}':
                    case ']':
                        indent--; NewLine(sb, indent); sb.Append(c); break;
                    case ',': sb.Append(c); NewLine(sb, indent); break;
                    case ':': sb.Append(": "); break;
                    default:
                        if (!char.IsWhiteSpace(c)) sb.Append(c);
                        break;
                }
            }
            return sb.ToString();
        }

        static void NewLine(StringBuilder sb, int indent)
        {
            sb.Append("\r\n");
            for (int i = 0; i < indent; i++) sb.Append("  ");
        }
    }
}
