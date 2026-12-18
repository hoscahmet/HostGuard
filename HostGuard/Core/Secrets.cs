using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace HostGuard.Core
{
    /// <summary>
    /// Stores secrets (API keys, bot token, e-mail password) encrypted with Windows DPAPI,
    /// so they are unreadable to other users and on other machines. Plain values from older versions are migrated on next save.
    /// </summary>
    public sealed class ProtectedStringConverter : JsonConverter<string>
    {
        private const string Prefix = "dpapi:";
        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("HostGuard.v3.secret");

        public override string Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            var s = reader.GetString() ?? "";
            if (!s.StartsWith(Prefix)) return s; // legacy plain value
            try
            {
                var data = ProtectedData.Unprotect(Convert.FromBase64String(s[Prefix.Length..]), Entropy, DataProtectionScope.CurrentUser);
                return Encoding.UTF8.GetString(data);
            }
            catch { return ""; }
        }

        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options)
        {
            if (string.IsNullOrEmpty(value)) { writer.WriteStringValue(""); return; }
            var enc = ProtectedData.Protect(Encoding.UTF8.GetBytes(value), Entropy, DataProtectionScope.CurrentUser);
            writer.WriteStringValue(Prefix + Convert.ToBase64String(enc));
        }
    }
}
