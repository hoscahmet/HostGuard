using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace HostGuard.Core.Yara
{
    /// <summary>
    /// Built-in YARA-compatible rule engine (common subset, no native dependency).
    /// Supports: meta, text strings (nocase, wide, ascii, fullword), hex strings (wildcards, nibbles, jumps, alternatives),
    /// regex strings (/re/is), conditions with and/or/not, comparisons, + -, $a, #a, @a[i], $a at N, $a in (A..B),
    /// any/all/none/N of them|($a*,$b), filesize, KB/MB, uint8/16/32(be), int8/16/32(be), true/false and references to other rules.
    /// Unsupported features (modules like pe.*, for..in loops, xor/base64) make that rule be skipped with an error message.
    /// </summary>
    public sealed class YaraEngine
    {
        public const int MaxScanBytes = 32 * 1024 * 1024;

        private readonly List<YaraRule> _rules = new();
        public IReadOnlyList<YaraRule> Rules => _rules;
        public List<string> Errors { get; } = new();

        public static string RulesDir => Path.Combine(Settings.DataDir, "rules");

        public static YaraEngine LoadDefault()
        {
            var e = new YaraEngine();
            try
            {
                Directory.CreateDirectory(RulesDir);
                // Always refresh the built-in rule file; user files are left untouched.
                using (var s = typeof(YaraEngine).Assembly.GetManifestResourceStream("HostGuard.Core.Yara.default_rules.gz"))
                    if (s != null)
                    {
                        using var gz = new System.IO.Compression.GZipStream(s, System.IO.Compression.CompressionMode.Decompress);
                        using var r = new StreamReader(gz);
                        File.WriteAllText(Path.Combine(RulesDir, "hostguard_default.yar"), r.ReadToEnd());
                    }
                foreach (var f in Directory.EnumerateFiles(RulesDir).Where(f => f.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".yara", StringComparison.OrdinalIgnoreCase)))
                    e.LoadFile(f);
            }
            catch (Exception ex) { e.Errors.Add("Rules folder: " + ex.Message); }
            return e;
        }

        public void LoadFile(string path)
        {
            try { LoadText(File.ReadAllText(path), Path.GetFileName(path)); }
            catch (Exception ex) { Errors.Add($"{Path.GetFileName(path)}: {ex.Message}"); }
        }

        public void LoadText(string text, string source = "inline")
        {
            var p = new RuleFileParser(text, source, this);
            p.ParseAll();
        }

        internal YaraRule? FindRule(string name) => _rules.FirstOrDefault(r => r.Name == name);
        internal void AddRule(YaraRule r) => _rules.Add(r);

        public List<YaraMatch> ScanFile(string path)
        {
            byte[] data;
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var len = (int)Math.Min(fs.Length, MaxScanBytes);
                data = new byte[len];
                int read = 0;
                while (read < len) { int n = fs.Read(data, read, len - read); if (n <= 0) break; read += n; }
                return Scan(data, fs.Length);
            }
            catch { return new List<YaraMatch>(); }
        }

        public List<YaraMatch> Scan(byte[] data, long? fileSize = null)
        {
            var ctx = new ScanContext(data, fileSize ?? data.Length);
            var result = new List<YaraMatch>();
            foreach (var r in _rules)
            {
                bool hit;
                try { hit = ctx.EvalRule(r); }
                catch { hit = false; }
                if (hit && !r.IsPrivate)
                {
                    result.Add(new YaraMatch
                    {
                        Rule = r.Name,
                        Description = r.Meta.TryGetValue("description", out var d) ? d : "",
                        Severity = r.Severity,
                        MatchedStrings = r.Strings.Where(s => ctx.Matches(s).Count > 0).Select(s => s.Id).ToList()
                    });
                }
            }
            return result;
        }
    }

    public sealed class YaraMatch
    {
        public string Rule { get; init; } = "";
        public string Description { get; init; } = "";
        public Severity Severity { get; init; }
        public List<string> MatchedStrings { get; init; } = new();
        public override string ToString() => $"{Rule}" + (Description.Length > 0 ? $" - {Description}" : "") + $" [{string.Join(", ", MatchedStrings)}]";
    }

    public sealed class YaraRule
    {
        public string Name { get; init; } = "";
        public string Source { get; init; } = "";
        public bool IsPrivate { get; init; }
        public List<string> Tags { get; } = new();
        public Dictionary<string, string> Meta { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<YaraString> Strings { get; } = new();
        internal Node Condition { get; set; } = null!;

        public Severity Severity =>
            Meta.TryGetValue("severity", out var s)
                ? s.ToLowerInvariant() switch { "critical" or "high" => Severity.Critical, "info" or "low" => Severity.Info, _ => Severity.Suspicious }
                : Severity.Suspicious;
    }

    public sealed class YaraString
    {
        public string Id { get; init; } = "";
        internal Regex Pattern { get; init; } = null!;
    }

    // =====================================================================================
    // Scan context / evaluation
    // =====================================================================================

    internal sealed class ScanContext
    {
        public readonly byte[] Data;
        public readonly string Text;   // Latin-1 view: one char per byte
        public readonly long FileSize;
        private readonly Dictionary<YaraString, List<int>> _cache = new();
        private readonly Dictionary<YaraRule, bool> _ruleCache = new();
        private readonly HashSet<YaraRule> _evaluating = new();
        public YaraRule? Current;

        public ScanContext(byte[] data, long fileSize)
        {
            Data = data;
            Text = Encoding.Latin1.GetString(data);
            FileSize = fileSize;
        }

        public List<int> Matches(YaraString s)
        {
            if (_cache.TryGetValue(s, out var l)) return l;
            l = new List<int>();
            try
            {
                for (var m = s.Pattern.Match(Text); m.Success && l.Count < 1000; m = m.NextMatch())
                {
                    l.Add(m.Index);
                    if (m.Length == 0) break;
                }
            }
            catch (RegexMatchTimeoutException) { }
            _cache[s] = l;
            return l;
        }

        public bool EvalRule(YaraRule r)
        {
            if (_ruleCache.TryGetValue(r, out var b)) return b;
            if (!_evaluating.Add(r)) return false; // recursion guard
            var prev = Current;
            Current = r;
            try { b = Node.ToBool(r.Condition.Eval(this)); }
            finally { Current = prev; _evaluating.Remove(r); }
            _ruleCache[r] = b;
            return b;
        }

        public long ReadInt(long offset, int size, bool signed, bool bigEndian)
        {
            if (offset < 0 || offset + size > Data.Length) return 0;
            ulong v = 0;
            for (int i = 0; i < size; i++)
            {
                var b = Data[offset + (bigEndian ? i : size - 1 - i)];
                v = (v << 8) | b;
            }
            if (!signed) return (long)v;
            return size switch { 1 => (sbyte)v, 2 => (short)v, _ => (int)v };
        }
    }

    internal abstract class Node
    {
        public abstract object Eval(ScanContext c);
        public static bool ToBool(object o) => o is bool b ? b : Convert.ToInt64(o) != 0;
        public static long ToLong(object o) => o is bool b ? (b ? 1 : 0) : Convert.ToInt64(o);
    }

    internal sealed class Const : Node { public object V = false; public override object Eval(ScanContext c) => V; }
    internal sealed class FileSizeNode : Node { public override object Eval(ScanContext c) => c.FileSize; }

    internal sealed class Unary : Node
    {
        public string Op = ""; public Node A = null!;
        public override object Eval(ScanContext c) => Op == "not" ? !ToBool(A.Eval(c)) : (object)(-ToLong(A.Eval(c)));
    }

    internal sealed class Binary : Node
    {
        public string Op = ""; public Node A = null!, B = null!;
        public override object Eval(ScanContext c)
        {
            switch (Op)
            {
                case "and": return ToBool(A.Eval(c)) && ToBool(B.Eval(c));
                case "or": return ToBool(A.Eval(c)) || ToBool(B.Eval(c));
            }
            long a = ToLong(A.Eval(c)), b = ToLong(B.Eval(c));
            return Op switch
            {
                "==" => a == b, "!=" => a != b, "<" => a < b, ">" => a > b, "<=" => a <= b, ">=" => a >= b,
                "+" => a + b, "-" => a - b, "*" => a * b, "\\" => b == 0 ? 0 : a / b, "%" => b == 0 ? 0 : a % b,
                "&" => a & b, "|" => a | b, "^" => a ^ b, "<<" => a << (int)b, ">>" => a >> (int)b,
                _ => throw new InvalidOperationException(Op)
            };
        }
    }

    internal sealed class StrRef : Node
    {
        public YaraString S = null!; public string Kind = "$"; // $ (bool), # (count), @ (offset)
        public Node? At, InLo, InHi, Index;
        public override object Eval(ScanContext c)
        {
            var m = c.Matches(S);
            switch (Kind)
            {
                case "#": return (long)m.Count;
                case "@":
                {
                    long i = Index == null ? 1 : ToLong(Index.Eval(c));
                    return i >= 1 && i <= m.Count ? m[(int)i - 1] : -1L;
                }
            }
            if (At != null) { var o = ToLong(At.Eval(c)); return m.Contains((int)o); }
            if (InLo != null) { long lo = ToLong(InLo.Eval(c)), hi = ToLong(InHi!.Eval(c)); return m.Any(x => x >= lo && x <= hi); }
            return m.Count > 0;
        }
    }

    internal sealed class OfNode : Node
    {
        public string Quant = "any"; public Node? Count; public List<YaraString> Set = new();
        public override object Eval(ScanContext c)
        {
            int hits = Set.Count(s => c.Matches(s).Count > 0);
            return Quant switch
            {
                "all" => hits == Set.Count,
                "any" => hits > 0,
                "none" => hits == 0,
                _ => hits >= ToLong(Count!.Eval(c))
            };
        }
    }

    internal sealed class IntRead : Node
    {
        public int Size; public bool Signed, BigEndian; public Node Offset = null!;
        public override object Eval(ScanContext c) => c.ReadInt(ToLong(Offset.Eval(c)), Size, Signed, BigEndian);
    }

    internal sealed class RuleRef : Node
    {
        public YaraRule R = null!;
        public override object Eval(ScanContext c) => c.EvalRule(R);
    }

    // =====================================================================================
    // Parsing
    // =====================================================================================

    internal sealed class RuleFileParser
    {
        private readonly string _s;
        private readonly string _src;
        private readonly YaraEngine _engine;
        private int _i;

        private static readonly HashSet<string> StringModifiers = new() { "nocase", "wide", "ascii", "fullword", "private" };

        public RuleFileParser(string s, string src, YaraEngine engine) { _s = s; _src = src; _engine = engine; }

        private bool Eof => _i >= _s.Length;
        private char Peek(int o = 0) => _i + o < _s.Length ? _s[_i + o] : '\0';

        private void SkipWs()
        {
            while (!Eof)
            {
                if (char.IsWhiteSpace(Peek())) { _i++; continue; }
                if (Peek() == '/' && Peek(1) == '/') { while (!Eof && Peek() != '\n') _i++; continue; }
                if (Peek() == '/' && Peek(1) == '*')
                {
                    var end = _s.IndexOf("*/", _i + 2, StringComparison.Ordinal);
                    _i = end < 0 ? _s.Length : end + 2; continue;
                }
                break;
            }
        }

        private string Ident()
        {
            SkipWs();
            int st = _i;
            while (!Eof && (char.IsLetterOrDigit(Peek()) || Peek() == '_')) _i++;
            return _s.Substring(st, _i - st);
        }

        private void Expect(char ch)
        {
            SkipWs();
            if (Peek() != ch) throw new FormatException($"expected '{ch}' at position {_i}");
            _i++;
        }

        private string ReadQuoted()
        {
            // assumes current char is '"'
            _i++;
            var sb = new StringBuilder();
            while (!Eof && Peek() != '"')
            {
                char ch = _s[_i++];
                if (ch == '\\' && !Eof)
                {
                    char e = _s[_i++];
                    switch (e)
                    {
                        case 'n': sb.Append('\n'); break;
                        case 't': sb.Append('\t'); break;
                        case 'r': sb.Append('\r'); break;
                        case '"': sb.Append('"'); break;
                        case '\\': sb.Append('\\'); break;
                        case 'x':
                            sb.Append((char)int.Parse(_s.Substring(_i, 2), NumberStyles.HexNumber));
                            _i += 2; break;
                        default: sb.Append('\\').Append(e); break;
                    }
                }
                else sb.Append(ch);
            }
            _i++; // closing quote
            return sb.ToString();
        }

        /// <summary>Skips to after the matching '}' of a rule whose body starts at the current position.</summary>
        private void SkipRuleBody()
        {
            int depth = 1;
            while (!Eof && depth > 0)
            {
                char ch = _s[_i++];
                if (ch == '"') { _i--; ReadQuoted(); }
                else if (ch == '{') depth++;
                else if (ch == '}') depth--;
            }
        }

        public void ParseAll()
        {
            while (true)
            {
                SkipWs();
                if (Eof) return;
                var w = Ident();
                if (w.Length == 0) { _i++; continue; }
                if (w is "import" or "include")
                {
                    SkipWs();
                    if (Peek() == '"') ReadQuoted();
                    continue;
                }
                bool isPrivate = false;
                while (w is "private" or "global") { if (w == "private") isPrivate = true; w = Ident(); }
                if (w != "rule") continue;

                var name = Ident();
                int bodyStart = -1;
                try
                {
                    var rule = new YaraRule { Name = name, Source = _src, IsPrivate = isPrivate };
                    SkipWs();
                    if (Peek() == ':')
                    {
                        _i++;
                        while (true) { SkipWs(); if (Peek() == '{') break; var t = Ident(); if (t.Length == 0) throw new FormatException("bad tag"); rule.Tags.Add(t); }
                    }
                    Expect('{');
                    bodyStart = _i;
                    ParseBody(rule);
                    _engine.AddRule(rule);
                }
                catch (Exception ex)
                {
                    _engine.Errors.Add($"{_src}: rule '{name}' skipped - {ex.Message}");
                    if (bodyStart >= 0) { _i = bodyStart; SkipRuleBody(); }
                }
            }
        }

        private void ParseBody(YaraRule rule)
        {
            while (true)
            {
                SkipWs();
                if (Peek() == '}') { _i++; break; }
                var section = Ident();
                Expect(':');
                switch (section)
                {
                    case "meta": ParseMeta(rule); break;
                    case "strings": ParseStrings(rule); break;
                    case "condition":
                        ParseCondition(rule);
                        return; // ParseCondition consumes the closing brace
                    default: throw new FormatException($"unknown section '{section}'");
                }
            }
            if (rule.Condition == null) throw new FormatException("missing condition");
        }

        private void ParseMeta(YaraRule rule)
        {
            while (true)
            {
                SkipWs();
                int save = _i;
                var key = Ident();
                SkipWs();
                if (key.Length == 0 || Peek() != '=') { _i = save; return; }
                _i++;
                SkipWs();
                string val;
                if (Peek() == '"') val = ReadQuoted();
                else val = Ident() is var x && x.Length > 0 ? x : ReadNumberRaw();
                rule.Meta[key] = val;
            }
        }

        private string ReadNumberRaw()
        {
            int st = _i;
            if (Peek() == '-') _i++;
            while (!Eof && char.IsLetterOrDigit(Peek())) _i++;
            return _s.Substring(st, _i - st);
        }

        private void ParseStrings(YaraRule rule)
        {
            int anon = 0;
            while (true)
            {
                SkipWs();
                if (Peek() != '$') return;
                _i++;
                var id = "$" + Ident();
                if (id == "$") id = "$_anon" + (++anon);
                Expect('=');
                SkipWs();
                string pattern;
                RegexOptions opts = RegexOptions.CultureInvariant;
                char kind = Peek();
                string? text = null;
                if (kind == '"') text = ReadQuoted();
                string? hex = null, rx = null;
                if (kind == '{')
                {
                    var end = _s.IndexOf('}', _i);
                    if (end < 0) throw new FormatException("unterminated hex string");
                    hex = _s.Substring(_i + 1, end - _i - 1);
                    _i = end + 1;
                }
                else if (kind == '/')
                {
                    _i++;
                    var sb = new StringBuilder();
                    while (!Eof && Peek() != '/')
                    {
                        if (Peek() == '\\' && Peek(1) == '/') { sb.Append('/'); _i += 2; continue; }
                        if (Peek() == '\\') { sb.Append(_s, _i, 2); _i += 2; continue; }
                        sb.Append(_s[_i++]);
                    }
                    _i++;
                    while (Peek() == 'i' || Peek() == 's')
                    {
                        if (Peek() == 'i') opts |= RegexOptions.IgnoreCase; else opts |= RegexOptions.Singleline;
                        _i++;
                    }
                    rx = sb.ToString();
                }
                else if (text == null) throw new FormatException($"bad string value for {id}");

                // modifiers
                bool nocase = false, wide = false, ascii = false, fullword = false;
                while (true)
                {
                    SkipWs();
                    int save = _i;
                    var m = Ident();
                    if (m.Length == 0) break;
                    if (m is "xor" or "base64" or "base64wide") throw new FormatException($"modifier '{m}' not supported");
                    if (!StringModifiers.Contains(m)) { _i = save; break; }
                    switch (m)
                    {
                        case "nocase": nocase = true; break;
                        case "wide": wide = true; break;
                        case "ascii": ascii = true; break;
                        case "fullword": fullword = true; break;
                    }
                }

                if (text != null)
                {
                    var variants = new List<string>();
                    if (ascii || !wide) variants.Add(EscapeText(text, false));
                    if (wide) variants.Add(EscapeText(text, true));
                    pattern = variants.Count == 1 ? variants[0] : "(?:" + string.Join("|", variants) + ")";
                    if (fullword) pattern = @"(?<![A-Za-z0-9_])" + pattern + @"(?![A-Za-z0-9_])";
                    if (nocase) opts |= RegexOptions.IgnoreCase;
                }
                else if (hex != null) pattern = HexToRegex(hex);
                else
                {
                    pattern = rx!;
                    if (nocase) opts |= RegexOptions.IgnoreCase;
                    if (wide) throw new FormatException("wide regex not supported");
                }

                rule.Strings.Add(new YaraString { Id = id, Pattern = new Regex(pattern, opts, TimeSpan.FromSeconds(2)) });
            }
        }

        private static string EscapeText(string text, bool wide)
        {
            // characters above 0xFF are encoded as UTF-8 bytes (as YARA does)
            var bytes = text.Any(ch => ch > 0xFF) ? Encoding.UTF8.GetBytes(text) : text.Select(ch => (byte)ch).ToArray();
            var sb = new StringBuilder();
            foreach (var b in bytes)
            {
                char ch = (char)b;
                if (char.IsAsciiLetterOrDigit(ch)) sb.Append(ch); else sb.Append("\\x").Append(b.ToString("X2"));
                if (wide) sb.Append("\\x00");
            }
            return sb.ToString();
        }

        internal static string HexToRegex(string hex)
        {
            var sb = new StringBuilder();
            var h = Regex.Replace(hex, @"//[^\n]*|/\*.*?\*/", "", RegexOptions.Singleline);
            int i = 0;
            while (i < h.Length)
            {
                char c = h[i];
                if (char.IsWhiteSpace(c)) { i++; continue; }
                if (c == '(') { sb.Append("(?:"); i++; continue; }
                if (c == ')') { sb.Append(')'); i++; continue; }
                if (c == '|') { sb.Append('|'); i++; continue; }
                if (c == '[')
                {
                    int end = h.IndexOf(']', i);
                    var range = h.Substring(i + 1, end - i - 1).Replace(" ", "");
                    i = end + 1;
                    if (range == "-") sb.Append(@"[\x00-\xFF]*?");
                    else if (!range.Contains('-')) sb.Append(@"[\x00-\xFF]{" + int.Parse(range) + "}");
                    else
                    {
                        var parts = range.Split('-');
                        sb.Append(@"[\x00-\xFF]{" + (parts[0].Length == 0 ? "0" : parts[0]) + "," + parts[1] + "}?");
                    }
                    continue;
                }
                if (i + 1 >= h.Length) throw new FormatException("odd hex string");
                char hi = h[i], lo = h[i + 1];
                i += 2;
                if (hi == '?' && lo == '?') sb.Append(@"[\x00-\xFF]");
                else if (hi == '?')
                {
                    int l = Convert.ToInt32(lo.ToString(), 16);
                    sb.Append('[');
                    for (int x = 0; x < 16; x++) sb.Append("\\x").Append(((x << 4) | l).ToString("X2"));
                    sb.Append(']');
                }
                else if (lo == '?')
                {
                    int hv = Convert.ToInt32(hi.ToString(), 16);
                    sb.Append(@"[\x").Append((hv << 4).ToString("X2")).Append(@"-\x").Append(((hv << 4) | 0xF).ToString("X2")).Append(']');
                }
                else sb.Append("\\x").Append(Convert.ToByte(new string(new[] { hi, lo }), 16).ToString("X2"));
            }
            return sb.ToString();
        }

        private void ParseCondition(YaraRule rule)
        {
            // condition runs until the closing brace of the rule (depth 0)
            int st = _i, depth = 0;
            while (!Eof)
            {
                char ch = Peek();
                if (ch == '"') { ReadQuoted(); continue; }
                if (ch == '{') depth++;
                if (ch == '}') { if (depth == 0) break; depth--; }
                _i++;
            }
            var cond = _s.Substring(st, _i - st);
            _i++; // closing brace
            var toks = CondLexer.Lex(cond);
            var p = new CondParser(toks, rule, _engine);
            rule.Condition = p.ParseExpression();
            if (!p.AtEnd) throw new FormatException($"unexpected '{p.PeekText}' in condition");
        }
    }

    internal static class CondLexer
    {
        private static readonly string[] Ops = { "==", "!=", "<=", ">=", "<<", ">>", "..", "<", ">", "(", ")", ",", "+", "-", "*", "\\", "%", "[", "]", "&", "|", "^", ":", "~" };

        public static List<string> Lex(string s)
        {
            var t = new List<string>();
            int i = 0;
            while (i < s.Length)
            {
                char c = s[i];
                if (char.IsWhiteSpace(c)) { i++; continue; }
                if (c == '/' && i + 1 < s.Length && s[i + 1] == '/') { while (i < s.Length && s[i] != '\n') i++; continue; }
                if (c == '/' && i + 1 < s.Length && s[i + 1] == '*') { var e = s.IndexOf("*/", i + 2, StringComparison.Ordinal); i = e < 0 ? s.Length : e + 2; continue; }
                if (c is '$' or '#' or '@')
                {
                    int st = i++;
                    while (i < s.Length && (char.IsLetterOrDigit(s[i]) || s[i] == '_')) i++;
                    if (i < s.Length && s[i] == '*') i++;
                    t.Add(s.Substring(st, i - st));
                    continue;
                }
                if (char.IsDigit(c))
                {
                    int st = i;
                    if (c == '0' && i + 1 < s.Length && (s[i + 1] == 'x' || s[i + 1] == 'X')) { i += 2; while (i < s.Length && Uri.IsHexDigit(s[i])) i++; }
                    else { while (i < s.Length && char.IsDigit(s[i])) i++; if (i + 1 < s.Length && (s.Substring(i, 2) is "KB" or "MB")) i += 2; }
                    t.Add(s.Substring(st, i - st));
                    continue;
                }
                if (char.IsLetter(c) || c == '_')
                {
                    int st = i;
                    while (i < s.Length && (char.IsLetterOrDigit(s[i]) || s[i] == '_' || s[i] == '.')) i++;
                    t.Add(s.Substring(st, i - st));
                    continue;
                }
                if (c == '"')
                {
                    int st = i++;
                    while (i < s.Length && s[i] != '"') { if (s[i] == '\\') i++; i++; }
                    i++;
                    t.Add(s.Substring(st, Math.Min(i, s.Length) - st));
                    continue;
                }
                var op = Ops.FirstOrDefault(o => string.CompareOrdinal(s, i, o, 0, o.Length) == 0);
                if (op == null) throw new FormatException($"unexpected character '{c}' in condition");
                t.Add(op);
                i += op.Length;
            }
            return t;
        }
    }

    internal sealed class CondParser
    {
        private readonly List<string> _t;
        private readonly YaraRule _rule;
        private readonly YaraEngine _engine;
        private int _p;

        public CondParser(List<string> t, YaraRule rule, YaraEngine engine) { _t = t; _rule = rule; _engine = engine; }

        public bool AtEnd => _p >= _t.Count;
        public string PeekText => AtEnd ? "<end>" : _t[_p];
        private string? Peek(int o = 0) => _p + o < _t.Count ? _t[_p + o] : null;
        private string Next() => _p < _t.Count ? _t[_p++] : throw new FormatException("unexpected end of condition");
        private bool Accept(string s) { if (Peek() == s) { _p++; return true; } return false; }
        private void Expect(string s) { if (!Accept(s)) throw new FormatException($"expected '{s}' but found '{PeekText}'"); }

        public Node ParseExpression() => ParseOr();

        private Node ParseOr()
        {
            var a = ParseAnd();
            while (Accept("or")) a = new Binary { Op = "or", A = a, B = ParseAnd() };
            return a;
        }

        private Node ParseAnd()
        {
            var a = ParseNot();
            while (Accept("and")) a = new Binary { Op = "and", A = a, B = ParseNot() };
            return a;
        }

        private Node ParseNot()
        {
            if (Accept("not")) return new Unary { Op = "not", A = ParseNot() };
            return ParseCmp();
        }

        private static readonly HashSet<string> CmpOps = new() { "==", "!=", "<", ">", "<=", ">=" };

        private Node ParseCmp()
        {
            var a = ParseBitOr();
            if (Peek() is string op && CmpOps.Contains(op)) { _p++; return new Binary { Op = op, A = a, B = ParseBitOr() }; }
            return a;
        }

        private Node ParseBitOr()
        {
            var a = ParseShift();
            while (Peek() is "|" or "&" or "^") { var op = Next(); a = new Binary { Op = op, A = a, B = ParseShift() }; }
            return a;
        }

        private Node ParseShift()
        {
            var a = ParseAdd();
            while (Peek() is "<<" or ">>") { var op = Next(); a = new Binary { Op = op, A = a, B = ParseAdd() }; }
            return a;
        }

        private Node ParseAdd()
        {
            var a = ParseMul();
            while (Peek() is "+" or "-") { var op = Next(); a = new Binary { Op = op, A = a, B = ParseMul() }; }
            return a;
        }

        private Node ParseMul()
        {
            var a = ParseUnary();
            while (Peek() is "*" or "\\" or "%") { var op = Next(); a = new Binary { Op = op, A = a, B = ParseUnary() }; }
            return a;
        }

        private Node ParseUnary()
        {
            if (Accept("-")) return new Unary { Op = "-", A = ParseUnary() };
            return ParsePrimary();
        }

        private static long ParseNumber(string s)
        {
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) return Convert.ToInt64(s.Substring(2), 16);
            if (s.EndsWith("KB")) return long.Parse(s[..^2]) * 1024;
            if (s.EndsWith("MB")) return long.Parse(s[..^2]) * 1024 * 1024;
            return long.Parse(s);
        }

        private YaraString FindString(string id)
        {
            var s = _rule.Strings.FirstOrDefault(x => x.Id == id);
            return s ?? throw new FormatException($"undefined string {id}");
        }

        private List<YaraString> ParseSet()
        {
            if (Accept("them")) return _rule.Strings.ToList();
            Expect("(");
            var set = new List<YaraString>();
            do
            {
                var id = Next();
                if (!id.StartsWith("$")) throw new FormatException($"bad set item '{id}'");
                if (id.EndsWith("*"))
                {
                    var prefix = id[..^1];
                    set.AddRange(_rule.Strings.Where(s => s.Id.StartsWith(prefix, StringComparison.Ordinal)));
                }
                else set.Add(FindString(id));
            } while (Accept(","));
            Expect(")");
            return set;
        }

        private Node ParsePrimary()
        {
            var t = Next();

            if (t == "(")
            {
                var e = ParseExpression();
                Expect(")");
                return e;
            }
            if (t == "true") return new Const { V = true };
            if (t == "false") return new Const { V = false };
            if (t == "filesize") return new FileSizeNode();
            if (t is "any" or "all" or "none")
            {
                Expect("of");
                return new OfNode { Quant = t, Set = ParseSet() };
            }
            if (char.IsDigit(t[0]))
            {
                var n = new Const { V = ParseNumber(t) };
                if (Peek() == "of")
                {
                    _p++;
                    return new OfNode { Quant = "n", Count = n, Set = ParseSet() };
                }
                if (Peek() == "%" && Peek(1) == "of") // "50% of them"
                {
                    _p += 2;
                    var set = ParseSet();
                    var cnt = (long)Math.Ceiling(set.Count * ParseNumber(t) / 100.0);
                    return new OfNode { Quant = "n", Count = new Const { V = cnt }, Set = set };
                }
                return n;
            }
            if (t.StartsWith("$"))
            {
                var r = new StrRef { S = FindString(t), Kind = "$" };
                if (Accept("at")) r.At = ParseAdd();
                else if (Accept("in"))
                {
                    Expect("(");
                    r.InLo = ParseAdd();
                    Expect("..");
                    r.InHi = ParseAdd();
                    Expect(")");
                }
                return r;
            }
            if (t.StartsWith("#")) return new StrRef { S = FindString("$" + t[1..]), Kind = "#" };
            if (t.StartsWith("@"))
            {
                var r = new StrRef { S = FindString("$" + t[1..]), Kind = "@" };
                if (Accept("[")) { r.Index = ParseExpression(); Expect("]"); }
                return r;
            }
            var mInt = Regex.Match(t, @"^(u?)int(8|16|32)(be)?$");
            if (mInt.Success)
            {
                Expect("(");
                var off = ParseExpression();
                Expect(")");
                return new IntRead { Size = int.Parse(mInt.Groups[2].Value) / 8, Signed = mInt.Groups[1].Value == "", BigEndian = mInt.Groups[3].Success, Offset = off };
            }
            var rule = _engine.FindRule(t);
            if (rule != null) return new RuleRef { R = rule };
            throw new FormatException($"unsupported identifier '{t}'");
        }
    }
}
