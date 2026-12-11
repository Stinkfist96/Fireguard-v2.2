using System.IO;
using System.Net;
using System.Text;

namespace FireGuard.Services;

public enum DnsRecordType : ushort
{
    A = 1,
    NS = 2,
    CNAME = 5,
    SOA = 6,
    PTR = 12,
    MX = 15,
    TXT = 16,
    AAAA = 28,
    ANY = 255
}

public enum DnsResponseCode : byte
{
    NoError = 0,
    FormErr = 1,
    ServFail = 2,
    NxDomain = 3,
    NotImp = 4,
    Refused = 5
}

public class DnsQuestion
{
    public string Name { get; set; } = string.Empty;
    public DnsRecordType Type { get; set; } = DnsRecordType.A;
    public ushort RawType { get; set; } = 1;
    public ushort Class { get; set; } = 1; // IN = 1

    public override string ToString() => $"{Name} IN {Type}";
}

public class DnsResourceRecord
{
    public string Name { get; set; } = string.Empty;
    public DnsRecordType Type { get; set; } = DnsRecordType.A;
    public ushort RawType { get; set; } = 1;
    public ushort Class { get; set; } = 1;
    public uint Ttl { get; set; }
    public byte[] Data { get; set; } = Array.Empty<byte>();

    public IPAddress? IpAddress { get; set; }
    public string? TargetName { get; set; } // For CNAME / PTR

    public override string ToString()
    {
        if (Type == DnsRecordType.A && IpAddress != null)
            return $"{Name} {Ttl}s IN A {IpAddress}";
        if (Type == DnsRecordType.AAAA && IpAddress != null)
            return $"{Name} {Ttl}s IN AAAA {IpAddress}";
        if (Type == DnsRecordType.CNAME && TargetName != null)
            return $"{Name} {Ttl}s IN CNAME {TargetName}";
        return $"{Name} {Ttl}s IN {Type} [{Data.Length} bytes]";
    }
}

public class DnsMessage
{
    public ushort Id { get; set; }
    public bool IsResponse { get; set; }
    public byte Opcode { get; set; }
    public bool AuthoritativeAnswer { get; set; }
    public bool Truncated { get; set; }
    public bool RecursionDesired { get; set; }
    public bool RecursionAvailable { get; set; }
    public DnsResponseCode ResponseCode { get; set; } = DnsResponseCode.NoError;

    public List<DnsQuestion> Questions { get; } = new();
    public List<DnsResourceRecord> Answers { get; } = new();
    public List<DnsResourceRecord> Authorities { get; } = new();
    public List<DnsResourceRecord> Additionals { get; } = new();

    public override string ToString() =>
        $"DNS Msg ID=0x{Id:X4} {(IsResponse ? "RESP" : "QUERY")} RCODE={ResponseCode} Q={Questions.Count} A={Answers.Count}";
}

/// <summary>
/// Pure RFC 1035 DNS wire packet parser and builder with zero external dependencies.
/// Supports RFC 1035 name compression, pointer loop detection, CNAME chains,
/// and synthetic response generation for Canary, AAAA, and Static hosts.
/// </summary>
public static class DnsPacketParser
{
    private const int HeaderLength = 12;
    private const int MaxCompressionJumps = 20;

    /// <summary>
    /// Reads transaction ID (first 2 bytes) from wire data.
    /// </summary>
    public static ushort GetTransactionId(byte[] wire)
    {
        if (wire == null || wire.Length < 2)
            return 0;
        return (ushort)((wire[0] << 8) | wire[1]);
    }

    /// <summary>
    /// Sets transaction ID in-place on wire data without re-serializing.
    /// </summary>
    public static void SetTransactionId(byte[] wire, ushort id)
    {
        if (wire != null && wire.Length >= 2)
        {
            wire[0] = (byte)(id >> 8);
            wire[1] = (byte)(id & 0xFF);
        }
    }

    /// <summary>
    /// Parses RFC 1035 wire packet bytes into a DnsMessage object.
    /// </summary>
    public static DnsMessage Parse(byte[] wire)
    {
        if (!TryParse(wire, out var msg) || msg == null)
            throw new FormatException("Invalid DNS wire packet format");
        return msg;
    }

    /// <summary>
    /// Safely attempts to parse RFC 1035 wire packet bytes. Returns false on invalid packet.
    /// </summary>
    public static bool TryParse(byte[]? wire, out DnsMessage? message)
    {
        message = null;
        if (wire == null || wire.Length < HeaderLength)
            return false;

        try
        {
            var msg = new DnsMessage();

            // Header (12 bytes)
            msg.Id = (ushort)((wire[0] << 8) | wire[1]);
            byte flags1 = wire[2];
            byte flags2 = wire[3];

            msg.IsResponse = (flags1 & 0x80) != 0;
            msg.Opcode = (byte)((flags1 >> 3) & 0x0F);
            msg.AuthoritativeAnswer = (flags1 & 0x04) != 0;
            msg.Truncated = (flags1 & 0x02) != 0;
            msg.RecursionDesired = (flags1 & 0x01) != 0;

            msg.RecursionAvailable = (flags2 & 0x80) != 0;
            msg.ResponseCode = (DnsResponseCode)(flags2 & 0x0F);

            ushort qdCount = (ushort)((wire[4] << 8) | wire[5]);
            ushort anCount = (ushort)((wire[6] << 8) | wire[7]);
            ushort nsCount = (ushort)((wire[8] << 8) | wire[9]);
            ushort arCount = (ushort)((wire[10] << 8) | wire[11]);

            int offset = HeaderLength;

            // Questions Section
            for (int i = 0; i < qdCount; i++)
            {
                if (!TryReadDomainName(wire, ref offset, out var qname))
                    return false;

                if (offset + 4 > wire.Length)
                    return false;

                ushort qtype = (ushort)((wire[offset] << 8) | wire[offset + 1]);
                ushort qclass = (ushort)((wire[offset + 2] << 8) | wire[offset + 3]);
                offset += 4;

                msg.Questions.Add(new DnsQuestion
                {
                    Name = qname,
                    RawType = qtype,
                    Type = Enum.IsDefined(typeof(DnsRecordType), qtype) ? (DnsRecordType)qtype : (DnsRecordType)qtype,
                    Class = qclass
                });
            }

            // Answers Section
            for (int i = 0; i < anCount; i++)
            {
                if (!TryReadResourceRecord(wire, ref offset, out var rr) || rr == null)
                    return false;
                msg.Answers.Add(rr);
            }

            // Authorities Section
            for (int i = 0; i < nsCount; i++)
            {
                if (!TryReadResourceRecord(wire, ref offset, out var rr) || rr == null)
                    return false;
                msg.Authorities.Add(rr);
            }

            // Additionals Section
            for (int i = 0; i < arCount; i++)
            {
                if (!TryReadResourceRecord(wire, ref offset, out var rr) || rr == null)
                    return false;
                msg.Additionals.Add(rr);
            }

            message = msg;
            return true;
        }
        catch
        {
            message = null;
            return false;
        }
    }

    private static bool TryReadResourceRecord(byte[] wire, ref int offset, out DnsResourceRecord? record)
    {
        record = null;
        if (!TryReadDomainName(wire, ref offset, out var name))
            return false;

        // Type(2) + Class(2) + TTL(4) + RDLENGTH(2) = 10 bytes
        if (offset + 10 > wire.Length)
            return false;

        ushort rtype = (ushort)((wire[offset] << 8) | wire[offset + 1]);
        ushort rclass = (ushort)((wire[offset + 2] << 8) | wire[offset + 3]);
        uint ttl = ((uint)wire[offset + 4] << 24) |
                   ((uint)wire[offset + 5] << 16) |
                   ((uint)wire[offset + 6] << 8) |
                   wire[offset + 7];
        ushort rdLength = (ushort)((wire[offset + 8] << 8) | wire[offset + 9]);
        offset += 10;

        if (offset + rdLength > wire.Length)
            return false;

        var rdata = new byte[rdLength];
        Array.Copy(wire, offset, rdata, 0, rdLength);

        var rr = new DnsResourceRecord
        {
            Name = name,
            RawType = rtype,
            Type = Enum.IsDefined(typeof(DnsRecordType), rtype) ? (DnsRecordType)rtype : (DnsRecordType)rtype,
            Class = rclass,
            Ttl = ttl,
            Data = rdata
        };

        // Parse typed RDATA
        if (rr.Type == DnsRecordType.A && rdLength == 4)
        {
            rr.IpAddress = new IPAddress(rdata);
        }
        else if (rr.Type == DnsRecordType.AAAA && rdLength == 16)
        {
            rr.IpAddress = new IPAddress(rdata);
        }
        else if (rr.Type == DnsRecordType.CNAME || rr.Type == DnsRecordType.PTR)
        {
            int rdataOffset = offset;
            if (TryReadDomainName(wire, ref rdataOffset, out var targetName))
            {
                rr.TargetName = targetName;
            }
        }

        offset += rdLength;
        record = rr;
        return true;
    }

    /// <summary>
    /// Reads an RFC 1035 encoded domain name (with pointer decompression and loop protection).
    /// </summary>
    public static bool TryReadDomainName(byte[] wire, ref int offset, out string domain)
    {
        domain = string.Empty;
        if (wire == null || offset >= wire.Length)
            return false;

        var sb = new StringBuilder();
        int curOffset = offset;
        bool jumped = false;
        int nextOffsetAfterLabels = -1;
        int jumps = 0;

        while (true)
        {
            if (curOffset >= wire.Length)
                return false;

            byte len = wire[curOffset];

            // 0x00 terminates root label
            if (len == 0)
            {
                if (!jumped)
                    nextOffsetAfterLabels = curOffset + 1;
                break;
            }

            // Pointer check: highest two bits set 0b11xxxxxx (0xC0)
            if ((len & 0xC0) == 0xC0)
            {
                if (curOffset + 1 >= wire.Length)
                    return false;

                if (!jumped)
                    nextOffsetAfterLabels = curOffset + 2;

                int pointerOffset = ((len & 0x3F) << 8) | wire[curOffset + 1];
                if (pointerOffset >= wire.Length || pointerOffset < HeaderLength)
                    return false;

                if (++jumps > MaxCompressionJumps)
                    return false; // Loop detected

                curOffset = pointerOffset;
                jumped = true;
                continue;
            }

            // High bits 01 or 10 are reserved in RFC 1035 and must not appear
            if ((len & 0xC0) != 0)
                return false;

            // RFC 1035 label length must not exceed 63
            if (len > 63)
                return false;

            // Regular label
            curOffset++;
            if (curOffset + len > wire.Length || sb.Length + len > 255)
                return false;

            if (sb.Length > 0)
                sb.Append('.');

            sb.Append(Encoding.ASCII.GetString(wire, curOffset, len));
            curOffset += len;
        }

        offset = jumped ? nextOffsetAfterLabels : (curOffset + 1);
        domain = sb.ToString();
        return true;
    }

    /// <summary>
    /// Extracts all resolved IPv4 addresses from answers, resolving any CNAME chains present.
    /// Protects against toxic/injected A records and nameserver glue records.
    /// </summary>
    public static List<string> ExtractIPv4Addresses(DnsMessage message)
    {
        var ips = new List<string>();
        if (message == null)
            return ips;

        // Build target alias set starting with question names
        var targetAliases = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var q in message.Questions)
        {
            if (!string.IsNullOrWhiteSpace(q.Name))
            {
                targetAliases.Add(q.Name.TrimEnd('.'));
            }
        }

        // Follow CNAME chains (e.g. digikala.com -> edge.digikala.com -> cdn.digikala.com)
        bool newAliasAdded;
        int maxFollow = 10;
        do
        {
            newAliasAdded = false;
            foreach (var ans in message.Answers)
            {
                if (ans.Type == DnsRecordType.CNAME && !string.IsNullOrEmpty(ans.TargetName))
                {
                    var owner = ans.Name.TrimEnd('.');
                    var target = ans.TargetName.TrimEnd('.');
                    if (targetAliases.Contains(owner) && targetAliases.Add(target))
                    {
                        newAliasAdded = true;
                    }
                }
            }
        } while (newAliasAdded && --maxFollow > 0);

        // Extract A records whose owner matches targetAliases
        foreach (var answer in message.Answers)
        {
            if (answer.Type == DnsRecordType.A && answer.IpAddress != null)
            {
                var owner = answer.Name.TrimEnd('.');
                if (targetAliases.Count == 0 || targetAliases.Contains(owner))
                {
                    var ipStr = answer.IpAddress.ToString();
                    if (!ips.Contains(ipStr, StringComparer.OrdinalIgnoreCase))
                    {
                        ips.Add(ipStr);
                    }
                }
            }
        }

        // If no A record in answers, check Additionals matching targetAliases (excluding glue for unrequested names)
        if (ips.Count == 0 && message.Additionals.Count > 0)
        {
            foreach (var add in message.Additionals)
            {
                if (add.Type == DnsRecordType.A && add.IpAddress != null)
                {
                    var owner = add.Name.TrimEnd('.');
                    if (targetAliases.Count == 0 || targetAliases.Contains(owner))
                    {
                        var ipStr = add.IpAddress.ToString();
                        if (!ips.Contains(ipStr, StringComparer.OrdinalIgnoreCase))
                        {
                            ips.Add(ipStr);
                        }
                    }
                }
            }
        }

        // Fallback: if CNAME resolution didn't match (e.g. malformed or empty question),
        // fallback to any A records strictly in Answers (never include unrequested glue from Additionals)
        if (ips.Count == 0)
        {
            foreach (var answer in message.Answers)
            {
                if (answer.Type == DnsRecordType.A && answer.IpAddress != null)
                {
                    var ipStr = answer.IpAddress.ToString();
                    if (!ips.Contains(ipStr, StringComparer.OrdinalIgnoreCase))
                    {
                        ips.Add(ipStr);
                    }
                }
            }
        }

        return ips;
    }

    /// <summary>
    /// Finds the end offset of the Question section in raw wire bytes.
    /// </summary>
    public static int FindQuestionSectionEnd(byte[] queryWire)
    {
        if (queryWire == null || queryWire.Length < HeaderLength)
            return -1;

        ushort qdCount = (ushort)((queryWire[4] << 8) | queryWire[5]);
        if (qdCount == 0)
            return HeaderLength;

        int offset = HeaderLength;
        for (int i = 0; i < qdCount; i++)
        {
            if (!TryReadDomainName(queryWire, ref offset, out _))
                return -1;
            offset += 4; // QTYPE(2) + QCLASS(2)
            if (offset > queryWire.Length)
                return -1;
        }

        return offset;
    }

    /// <summary>
    /// Builds an RFC 1035 empty NOERROR response with 0 answers (for AAAA IPv6 suppression).
    /// </summary>
    public static byte[] BuildEmptyNoErrorResponse(byte[] queryWire, ushort? customId = null)
    {
        if (queryWire == null || queryWire.Length < HeaderLength)
            return Array.Empty<byte>();

        int qEnd = FindQuestionSectionEnd(queryWire);
        if (qEnd < HeaderLength || qEnd > queryWire.Length)
            return Array.Empty<byte>();

        int qLen = Math.Max(0, qEnd - HeaderLength);
        var resp = new byte[HeaderLength + qLen];

        ushort id = customId ?? GetTransactionId(queryWire);
        resp[0] = (byte)(id >> 8);
        resp[1] = (byte)(id & 0xFF);

        // Flags: QR=1, RD copied, RA=1, RCODE=0 (NOERROR)
        byte rdFlag = queryWire.Length > 2 ? (byte)(queryWire[2] & 0x01) : (byte)0x01;
        resp[2] = (byte)(0x80 | rdFlag); // QR=1, Opcode=0
        resp[3] = 0x80;                  // RA=1, RCODE=0 (NoError)

        // QDCOUNT from query, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
        resp[4] = queryWire.Length > 4 ? queryWire[4] : (byte)0;
        resp[5] = queryWire.Length > 5 ? queryWire[5] : (byte)1;
        resp[6] = 0; resp[7] = 0; // ANCOUNT = 0
        resp[8] = 0; resp[9] = 0; // NSCOUNT = 0
        resp[10] = 0; resp[11] = 0; // ARCOUNT = 0

        // Copy question section
        if (qLen > 0)
        {
            Array.Copy(queryWire, HeaderLength, resp, HeaderLength, qLen);
        }

        return resp;
    }

    /// <summary>
    /// Builds an RFC 1035 NXDOMAIN response (for canary domain 'use-application-dns.net').
    /// </summary>
    public static byte[] BuildNxDomainResponse(byte[] queryWire, ushort? customId = null)
    {
        if (queryWire == null || queryWire.Length < HeaderLength)
            return Array.Empty<byte>();

        int qEnd = FindQuestionSectionEnd(queryWire);
        if (qEnd < HeaderLength || qEnd > queryWire.Length)
            return Array.Empty<byte>();

        int qLen = Math.Max(0, qEnd - HeaderLength);
        var resp = new byte[HeaderLength + qLen];

        ushort id = customId ?? GetTransactionId(queryWire);
        resp[0] = (byte)(id >> 8);
        resp[1] = (byte)(id & 0xFF);

        // Flags: QR=1, RD copied, RA=1, RCODE=3 (NXDOMAIN)
        byte rdFlag = queryWire.Length > 2 ? (byte)(queryWire[2] & 0x01) : (byte)0x01;
        resp[2] = (byte)(0x80 | rdFlag); // QR=1, Opcode=0
        resp[3] = (byte)(0x80 | 0x03);   // RA=1, RCODE=3 (NxDomain)

        resp[4] = queryWire.Length > 4 ? queryWire[4] : (byte)0;
        resp[5] = queryWire.Length > 5 ? queryWire[5] : (byte)1;
        resp[6] = 0; resp[7] = 0; // ANCOUNT = 0
        resp[8] = 0; resp[9] = 0; // NSCOUNT = 0
        resp[10] = 0; resp[11] = 0; // ARCOUNT = 0

        if (qLen > 0)
        {
            Array.Copy(queryWire, HeaderLength, resp, HeaderLength, qLen);
        }

        return resp;
    }

    /// <summary>
    /// Builds an RFC 1035 SERVFAIL response.
    /// </summary>
    public static byte[] BuildServFailResponse(byte[] queryWire, ushort? customId = null)
    {
        if (queryWire == null || queryWire.Length < HeaderLength)
            return Array.Empty<byte>();

        int qEnd = FindQuestionSectionEnd(queryWire);
        if (qEnd < HeaderLength || qEnd > queryWire.Length)
            return Array.Empty<byte>();

        int qLen = Math.Max(0, qEnd - HeaderLength);
        var resp = new byte[HeaderLength + qLen];

        ushort id = customId ?? GetTransactionId(queryWire);
        resp[0] = (byte)(id >> 8);
        resp[1] = (byte)(id & 0xFF);

        byte rdFlag = queryWire.Length > 2 ? (byte)(queryWire[2] & 0x01) : (byte)0x01;
        resp[2] = (byte)(0x80 | rdFlag);
        resp[3] = (byte)(0x80 | 0x02); // RCODE=2 (ServFail)

        resp[4] = queryWire.Length > 4 ? queryWire[4] : (byte)0;
        resp[5] = queryWire.Length > 5 ? queryWire[5] : (byte)1;
        resp[6] = 0; resp[7] = 0;
        resp[8] = 0; resp[9] = 0;
        resp[10] = 0; resp[11] = 0;

        if (qLen > 0)
        {
            Array.Copy(queryWire, HeaderLength, resp, HeaderLength, qLen);
        }

        return resp;
    }

    /// <summary>
    /// Builds a synthetic RFC 1035 A record response for static hosts (e.g. dns.google -> 8.8.8.8).
    /// </summary>
    public static byte[] BuildARecordResponse(byte[] queryWire, IPAddress ip, uint ttl = 3600, ushort? customId = null)
    {
        ArgumentNullException.ThrowIfNull(ip);
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }
        if (ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            throw new ArgumentException("Only IPv4 addresses supported for A records", nameof(ip));

        if (queryWire == null || queryWire.Length < HeaderLength)
            return Array.Empty<byte>();

        int qEnd = FindQuestionSectionEnd(queryWire);
        if (qEnd < HeaderLength || qEnd > queryWire.Length)
            return Array.Empty<byte>();

        int qLen = Math.Max(0, qEnd - HeaderLength);
        if (qLen < 5)
            return Array.Empty<byte>();

        const int answerLen = 16; // Pointer(2) + Type(2) + Class(2) + TTL(4) + RDLen(2) + IPv4(4)
        var resp = new byte[HeaderLength + qLen + answerLen];

        ushort id = customId ?? GetTransactionId(queryWire);
        resp[0] = (byte)(id >> 8);
        resp[1] = (byte)(id & 0xFF);

        // Flags: QR=1, AA=1, RD copied, RA=1, RCODE=0
        byte rdFlag = queryWire.Length > 2 ? (byte)(queryWire[2] & 0x01) : (byte)0x01;
        resp[2] = (byte)(0x84 | rdFlag);
        resp[3] = 0x80;

        resp[4] = queryWire.Length > 4 ? queryWire[4] : (byte)0;
        resp[5] = queryWire.Length > 5 ? queryWire[5] : (byte)1;
        resp[6] = 0; resp[7] = 1; // ANCOUNT = 1
        resp[8] = 0; resp[9] = 0;
        resp[10] = 0; resp[11] = 0;

        // Copy question section
        if (qLen > 0)
        {
            Array.Copy(queryWire, HeaderLength, resp, HeaderLength, qLen);
        }

        int aOffset = HeaderLength + qLen;

        // NAME: Compression pointer to offset 12 (0xC00C, standard start of QNAME)
        resp[aOffset] = 0xC0;
        resp[aOffset + 1] = 0x0C;

        // TYPE: 0x0001 (A)
        resp[aOffset + 2] = 0x00;
        resp[aOffset + 3] = 0x01;

        // CLASS: 0x0001 (IN)
        resp[aOffset + 4] = 0x00;
        resp[aOffset + 5] = 0x01;

        // TTL
        resp[aOffset + 6] = (byte)(ttl >> 24);
        resp[aOffset + 7] = (byte)(ttl >> 16);
        resp[aOffset + 8] = (byte)(ttl >> 8);
        resp[aOffset + 9] = (byte)(ttl & 0xFF);

        // RDLENGTH: 4
        resp[aOffset + 10] = 0x00;
        resp[aOffset + 11] = 0x04;

        // RDATA (4 bytes of IPv4)
        var ipBytes = ip.GetAddressBytes();
        resp[aOffset + 12] = ipBytes[0];
        resp[aOffset + 13] = ipBytes[1];
        resp[aOffset + 14] = ipBytes[2];
        resp[aOffset + 15] = ipBytes[3];

        return resp;
    }

    /// <summary>
    /// Writes a domain name in RFC 1035 label format into a byte stream.
    /// </summary>
    public static void WriteDomainName(BinaryWriter writer, string domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            writer.Write((byte)0);
            return;
        }

        var parts = domain.TrimEnd('.').Split('.');
        foreach (var part in parts)
        {
            if (string.IsNullOrEmpty(part))
                continue;

            var bytes = Encoding.ASCII.GetBytes(part);
            byte len = (byte)Math.Min(bytes.Length, 63);
            writer.Write(len);
            writer.Write(bytes, 0, len);
        }
        writer.Write((byte)0);
    }

    /// <summary>
    /// Encodes a full DnsMessage back into wire bytes.
    /// </summary>
    public static byte[] ToWire(DnsMessage message)
    {
        using var ms = new MemoryStream();
        using var bw = new BinaryWriter(ms);

        // Header
        bw.Write((byte)(message.Id >> 8));
        bw.Write((byte)(message.Id & 0xFF));

        byte flags1 = 0;
        if (message.IsResponse) flags1 |= 0x80;
        flags1 |= (byte)((message.Opcode & 0x0F) << 3);
        if (message.AuthoritativeAnswer) flags1 |= 0x04;
        if (message.Truncated) flags1 |= 0x02;
        if (message.RecursionDesired) flags1 |= 0x01;
        bw.Write(flags1);

        byte flags2 = 0;
        if (message.RecursionAvailable) flags2 |= 0x80;
        flags2 |= (byte)((byte)message.ResponseCode & 0x0F);
        bw.Write(flags2);

        bw.Write((byte)(message.Questions.Count >> 8));
        bw.Write((byte)(message.Questions.Count & 0xFF));

        bw.Write((byte)(message.Answers.Count >> 8));
        bw.Write((byte)(message.Answers.Count & 0xFF));

        bw.Write((byte)(message.Authorities.Count >> 8));
        bw.Write((byte)(message.Authorities.Count & 0xFF));

        bw.Write((byte)(message.Additionals.Count >> 8));
        bw.Write((byte)(message.Additionals.Count & 0xFF));

        // Questions
        foreach (var q in message.Questions)
        {
            WriteDomainName(bw, q.Name);
            bw.Write((byte)(q.RawType >> 8));
            bw.Write((byte)(q.RawType & 0xFF));
            bw.Write((byte)(q.Class >> 8));
            bw.Write((byte)(q.Class & 0xFF));
        }

        // Answers
        foreach (var rr in message.Answers)
        {
            WriteResourceRecord(bw, rr);
        }

        // Authorities
        foreach (var rr in message.Authorities)
        {
            WriteResourceRecord(bw, rr);
        }

        // Additionals
        foreach (var rr in message.Additionals)
        {
            WriteResourceRecord(bw, rr);
        }

        return ms.ToArray();
    }

    private static void WriteResourceRecord(BinaryWriter bw, DnsResourceRecord rr)
    {
        WriteDomainName(bw, rr.Name);
        bw.Write((byte)(rr.RawType >> 8));
        bw.Write((byte)(rr.RawType & 0xFF));
        bw.Write((byte)(rr.Class >> 8));
        bw.Write((byte)(rr.Class & 0xFF));
        bw.Write((byte)(rr.Ttl >> 24));
        bw.Write((byte)(rr.Ttl >> 16));
        bw.Write((byte)(rr.Ttl >> 8));
        bw.Write((byte)(rr.Ttl & 0xFF));

        byte[] rdata;
        if (rr.Type == DnsRecordType.A && rr.IpAddress != null)
        {
            var ip = rr.IpAddress.IsIPv4MappedToIPv6 ? rr.IpAddress.MapToIPv4() : rr.IpAddress;
            rdata = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                ? ip.GetAddressBytes()
                : Array.Empty<byte>();
        }
        else if (rr.Type == DnsRecordType.AAAA && rr.IpAddress != null)
        {
            var ip = rr.IpAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                ? rr.IpAddress.MapToIPv6()
                : rr.IpAddress;
            rdata = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                ? ip.GetAddressBytes()
                : Array.Empty<byte>();
        }
        else if (rr.Type == DnsRecordType.CNAME && !string.IsNullOrEmpty(rr.TargetName))
        {
            using var ms = new MemoryStream();
            using var nameWriter = new BinaryWriter(ms);
            WriteDomainName(nameWriter, rr.TargetName);
            rdata = ms.ToArray();
        }
        else
        {
            rdata = rr.Data ?? Array.Empty<byte>();
        }

        bw.Write((byte)(rdata.Length >> 8));
        bw.Write((byte)(rdata.Length & 0xFF));
        bw.Write(rdata);
    }
}
