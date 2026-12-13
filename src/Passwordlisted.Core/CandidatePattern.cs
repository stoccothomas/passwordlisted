// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text;

namespace Passwordlisted.Core;

/// <summary>The pattern cannot be used: the message says why and where.</summary>
public sealed class PatternException(string message) : Exception(message);

/// <summary>
/// A regular expression that describes a finite set of passwords, every one of which can be listed:
/// <c>[jJ]uventus(19|20)\d\d[!$]?</c>. The subset of the usual syntax that makes sense for this:
/// <list type="bullet">
/// <item>literal characters, and <c>\</c> before a special character to take it as it is;</item>
/// <item>classes: <c>[abc]</c>, <c>[a-z0-9]</c>, <c>[^...]</c>, <c>\d</c>, <c>\w</c>, <c>\s</c> (space),
/// <c>\D</c>, <c>\W</c>, <c>\S</c>, and <c>.</c> for any printable ASCII character, space included;</item>
/// <item>groups <c>( )</c> and <c>(?: )</c>, alternatives <c>|</c>;</item>
/// <item>quantifiers <c>?</c>, <c>{n}</c>, <c>{m,n}</c>. Those without an upper limit get one,
/// <see cref="OpenEndedMax"/>: <c>*</c> is <c>{0,5}</c>, <c>+</c> is <c>{1,5}</c>, <c>{m,}</c> is <c>{m,5}</c>
/// (or <c>{m}</c> when m is larger);</item>
/// <item><c>^</c> at the start and <c>$</c> at the end are accepted and change nothing: the whole password is matched.</item>
/// </list>
/// The candidates are numbered from 0 to <see cref="Count"/> - 1; alternatives that overlap make
/// duplicates, which the search reports once.
/// </summary>
public sealed class CandidatePattern
{
    /// <summary>Printable ASCII, space included: what <c>.</c> and the negated classes draw from.</summary>
    public const string Printable = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~";

    private const int MaxRepeat = 64;

    /// <summary>The upper limit given to <c>*</c>, <c>+</c> and <c>{m,}</c>: every password must be listed.</summary>
    public const int OpenEndedMax = 5;

    private readonly Node _root;

    public string Source { get; }

    /// <summary>How many candidates the pattern makes, or <see cref="long.MaxValue"/> when they are too many to count.</summary>
    public long Count => _root.Count;

    private CandidatePattern(string source, Node root)
    {
        Source = source;
        _root = root;
    }

    public static CandidatePattern Parse(string pattern)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        var p = new Parser(pattern);
        return new CandidatePattern(pattern, p.ParseAll());
    }

    /// <summary>The candidate with this number. Within a quantifier, fewer repetitions come first.</summary>
    public string Candidate(long index)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(index);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, Count);
        var sb = new StringBuilder();
        _root.Write(index, sb);
        return sb.ToString();
    }

    private static long Add(long a, long b) => a > long.MaxValue - b ? long.MaxValue : a + b;
    private static long Multiply(long a, long b) => a == 0 || b == 0 ? 0 : a > long.MaxValue / b ? long.MaxValue : a * b;

    private abstract class Node
    {
        public abstract long Count { get; }
        public abstract void Write(long index, StringBuilder sb);
    }

    private sealed class CharSet(string chars) : Node
    {
        public string Chars => chars;
        public override long Count => chars.Length;
        public override void Write(long index, StringBuilder sb) => sb.Append(chars[(int)index]);
    }

    /// <summary>Parts one after the other: the first one changes slowest.</summary>
    private sealed class Sequence(List<Node> parts) : Node
    {
        public override long Count { get; } = parts.Aggregate(1L, (c, n) => Multiply(c, n.Count));

        public override void Write(long index, StringBuilder sb)
        {
            // Mixed radix: the last part is the lowest digit.
            Span<long> digits = parts.Count <= 64 ? stackalloc long[parts.Count] : new long[parts.Count];
            for (var i = parts.Count - 1; i >= 0; i--)
            {
                var c = parts[i].Count;
                digits[i] = index % c;
                index /= c;
            }
            for (var i = 0; i < parts.Count; i++) parts[i].Write(digits[i], sb);
        }
    }

    private sealed class Alternation(List<Node> options) : Node
    {
        public override long Count { get; } = options.Aggregate(0L, (c, n) => Add(c, n.Count));

        public override void Write(long index, StringBuilder sb)
        {
            foreach (var o in options)
            {
                if (index < o.Count) { o.Write(index, sb); return; }
                index -= o.Count;
            }
        }
    }

    private sealed class Repeat : Node
    {
        private readonly Node _item;
        private readonly int _min, _max;

        public Repeat(Node item, int min, int max)
        {
            _item = item;
            _min = min;
            _max = max;
            long total = 0;
            for (var k = min; k <= max; k++) total = Add(total, Power(k));
            Count = total;
        }

        public override long Count { get; }

        private long Power(int k)
        {
            long p = 1;
            for (var i = 0; i < k; i++) p = Multiply(p, _item.Count);
            return p;
        }

        public override void Write(long index, StringBuilder sb)
        {
            for (var k = _min; k <= _max; k++)
            {
                var size = Power(k);
                if (index >= size) { index -= size; continue; }
                Span<long> digits = stackalloc long[k];
                for (var i = k - 1; i >= 0; i--)
                {
                    digits[i] = index % _item.Count;
                    index /= _item.Count;
                }
                for (var i = 0; i < k; i++) _item.Write(digits[i], sb);
                return;
            }
        }
    }

    private sealed class Parser(string text)
    {
        private int _pos;

        public Node ParseAll()
        {
            if (Peek() == '^') _pos++;
            var node = ParseAlternation();
            if (Peek() == '$' && _pos == text.Length - 1) _pos++;
            if (_pos < text.Length)
                throw Fail(text[_pos] == ')' ? "')' without a matching '('" : $"unexpected '{text[_pos]}'");
            return node;
        }

        private char? Peek() => _pos < text.Length ? text[_pos] : null;

        private PatternException Fail(string message) => new($"{message} at position {_pos + 1}");

        private Node ParseAlternation()
        {
            var options = new List<Node> { ParseSequence() };
            while (Peek() == '|')
            {
                _pos++;
                options.Add(ParseSequence());
            }
            return options.Count == 1 ? options[0] : new Alternation(options);
        }

        private Node ParseSequence()
        {
            var parts = new List<Node>();
            while (Peek() is { } c && c != '|' && c != ')')
            {
                if (c == '$' && _pos == text.Length - 1) break;
                parts.Add(ParseQuantified());
            }
            return parts.Count == 1 ? parts[0] : new Sequence(parts);
        }

        private Node ParseQuantified()
        {
            var atom = ParseAtom();
            while (true)
            {
                switch (Peek())
                {
                    case '?':
                        _pos++;
                        atom = new Repeat(atom, 0, 1);
                        break;
                    case '*':
                        _pos++;
                        atom = new Repeat(atom, 0, OpenEndedMax);
                        break;
                    case '+':
                        _pos++;
                        atom = new Repeat(atom, 1, OpenEndedMax);
                        break;
                    case '{' when TryParseBraces(out var min, out var max):
                        atom = new Repeat(atom, min, max);
                        break;
                    default:
                        return atom;
                }
            }
        }

        /// <summary>{n} or {m,n}. A '{' that does not start a quantifier is a literal, as in most regex engines.</summary>
        private bool TryParseBraces(out int min, out int max)
        {
            min = max = 0;
            var close = text.IndexOf('}', _pos);
            if (close < 0) return false;
            var inside = text[(_pos + 1)..close];
            var parts = inside.Split(',');
            if (parts.Length > 2 || parts[0].Length == 0 || !parts.All(p => p.Length == 0 || p.All(char.IsAsciiDigit))) return false;
            min = int.Parse(parts[0]);
            max = parts.Length == 1 ? min : parts[1].Length == 0 ? Math.Max(min, OpenEndedMax) : int.Parse(parts[1]);
            if (max < min) throw Fail($"{{{inside}}}: the maximum is smaller than the minimum");
            if (max > MaxRepeat) throw Fail($"{{{inside}}}: at most {MaxRepeat} repetitions");
            _pos = close + 1;
            return true;
        }

        private Node ParseAtom()
        {
            var c = text[_pos];
            switch (c)
            {
                case '(':
                    _pos++;
                    if (text.AsSpan(_pos).StartsWith("?:")) _pos += 2;
                    else if (Peek() == '?') throw Fail("only plain groups ( ) and (?: ) are supported");
                    var inner = ParseAlternation();
                    if (Peek() != ')') throw Fail("missing ')'");
                    _pos++;
                    return inner;
                case '[':
                    return ParseClass();
                case '.':
                    _pos++;
                    return new CharSet(Printable);
                case '\\':
                    _pos++;
                    return ParseEscape();
                case '?' or '*' or '+':
                    throw Fail($"'{c}' must follow something to repeat");
                default:
                    // A character outside the BMP (an emoji) is two UTF-16 units and must stay whole.
                    if (char.IsHighSurrogate(c) && _pos + 1 < text.Length && char.IsLowSurrogate(text[_pos + 1]))
                    {
                        _pos += 2;
                        return new Literal(text.Substring(_pos - 2, 2));
                    }
                    _pos++;
                    return new CharSet(c.ToString());
            }
        }

        private CharSet ParseEscape()
        {
            if (_pos >= text.Length) throw Fail("'\\' at the end of the pattern");
            var c = text[_pos++];
            return c switch
            {
                'd' => new CharSet("0123456789"),
                'w' => new CharSet("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"),
                's' => new CharSet(" "),
                'D' => new CharSet(Except("0123456789")),
                'W' => new CharSet(Except("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz")),
                'S' => new CharSet(Except(" ")),
                _ when char.IsAsciiLetterOrDigit(c) => throw Fail($"'\\{c}' is not supported"),
                _ => new CharSet(c.ToString()),
            };
        }

        private static string Except(string chars) => new(Printable.Where(ch => !chars.Contains(ch)).ToArray());

        private Node ParseClass()
        {
            var start = _pos++;
            var negate = Peek() == '^';
            if (negate) _pos++;
            var set = new List<char>();
            var first = true;
            while (true)
            {
                if (_pos >= text.Length) { _pos = start; throw Fail("missing ']'"); }
                var c = text[_pos];
                if (c == ']' && !first) { _pos++; break; }
                first = false;
                if (c == '\\')
                {
                    _pos++;
                    set.AddRange(ParseEscape().Chars);
                    continue;
                }
                _pos++;
                if (Peek() == '-' && _pos + 1 < text.Length && text[_pos + 1] != ']')
                {
                    var to = text[_pos + 1];
                    if (to < c) throw Fail($"range {c}-{to} goes backwards");
                    _pos += 2;
                    for (var ch = c; ch <= to; ch++) set.Add(ch);
                }
                else set.Add(c);
            }
            var chars = negate ? Except(new string(set.ToArray())) : new string(set.Distinct().ToArray());
            if (chars.Length == 0) throw Fail("empty class");
            return new CharSet(chars);
        }
    }

    private sealed class Literal(string s) : Node
    {
        public override long Count => 1;
        public override void Write(long index, StringBuilder sb) => sb.Append(s);
    }
}
