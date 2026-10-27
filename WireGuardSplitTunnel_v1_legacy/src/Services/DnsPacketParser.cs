using System.Net;

namespace WireGuardSplitTunnel.Services;

/// <summary>
/// Represents a parsed DNS response with query domain and answer records.
/// </summary>
public class DnsResponse
{
    public ushort Id { get; set; }
    public bool IsResponse { get; set; }
    public string QueryDomain { get; set; } = "";
    public List<DnsRecord> Answers { get; set; } = new();
}

/// <summary>
/// A single DNS resource record (A or AAAA).
/// </summary>
public class DnsRecord
{
    public string Name { get; set; } = "";
    public ushort Type { get; set; }       // 1 = A (IPv4), 28 = AAAA (IPv6)
    public uint TTL { get; set; }
    public string Data { get; set; } = ""; // IP address as string
}

/// <summary>
/// Minimal DNS packet parser. Extracts domain names from questions and IP addresses
/// from A/AAAA answer records. Handles DNS label compression.
/// </summary>
public static class DnsPacketParser
{
    private const ushort TYPE_A = 1;
    private const ushort TYPE_AAAA = 28;

    /// <summary>
    /// Attempts to parse a DNS packet. Returns null on malformed input.
    /// </summary>
    public static DnsResponse? TryParse(byte[] data, int length)
    {
        try
        {
            if (length < 12) return null; // DNS header is 12 bytes minimum

            var response = new DnsResponse();

            // Parse header
            response.Id = ReadUInt16(data, 0);
            var flags = ReadUInt16(data, 2);
            response.IsResponse = (flags & 0x8000) != 0;

            var qdCount = ReadUInt16(data, 4);  // Question count
            var anCount = ReadUInt16(data, 6);  // Answer count
            // nsCount at offset 8, arCount at offset 10 — we skip these sections

            int offset = 12;

            // Parse questions
            for (int i = 0; i < qdCount && offset < length; i++)
            {
                var domain = ReadDomainName(data, offset, length, out var newOffset);
                if (domain == null) return null;

                if (i == 0) response.QueryDomain = domain;

                offset = newOffset;
                offset += 4; // Skip QTYPE (2) + QCLASS (2)
            }

            // Parse answers
            for (int i = 0; i < anCount && offset < length; i++)
            {
                var name = ReadDomainName(data, offset, length, out var newOffset);
                if (name == null) return null;
                offset = newOffset;

                if (offset + 10 > length) break; // Need TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2)

                var type = ReadUInt16(data, offset); offset += 2;
                var _ = ReadUInt16(data, offset); offset += 2;  // CLASS
                var ttl = ReadUInt32(data, offset); offset += 4;
                var rdLength = ReadUInt16(data, offset); offset += 2;

                if (offset + rdLength > length) break;

                var record = new DnsRecord
                {
                    Name = name,
                    Type = type,
                    TTL = ttl
                };

                // Parse record data for A and AAAA types
                if (type == TYPE_A && rdLength == 4)
                {
                    record.Data = new IPAddress(new ReadOnlySpan<byte>(data, offset, 4)).ToString();
                    response.Answers.Add(record);
                }
                else if (type == TYPE_AAAA && rdLength == 16)
                {
                    record.Data = new IPAddress(new ReadOnlySpan<byte>(data, offset, 16)).ToString();
                    response.Answers.Add(record);
                }

                offset += rdLength;
            }

            return response;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Reads a DNS domain name from the packet, handling label compression.
    /// </summary>
    private static string? ReadDomainName(byte[] data, int offset, int length, out int newOffset)
    {
        var parts = new List<string>();
        newOffset = -1;
        bool jumped = false;
        int maxJumps = 50; // Safety: prevent infinite loops from malformed packets
        int jumps = 0;
        int currentOffset = offset;

        while (currentOffset < length)
        {
            if (jumps++ > maxJumps) return null;

            var labelLen = data[currentOffset];

            // End of name
            if (labelLen == 0)
            {
                if (!jumped) newOffset = currentOffset + 1;
                break;
            }

            // Compression pointer: top 2 bits are 11
            if ((labelLen & 0xC0) == 0xC0)
            {
                if (currentOffset + 1 >= length) return null;

                if (!jumped) newOffset = currentOffset + 2;
                jumped = true;

                // Compute pointer offset (lower 14 bits)
                int pointerOffset = ((labelLen & 0x3F) << 8) | data[currentOffset + 1];
                if (pointerOffset >= length) return null;

                currentOffset = pointerOffset;
                continue;
            }

            // Regular label
            currentOffset++;
            if (currentOffset + labelLen > length) return null;

            var label = System.Text.Encoding.ASCII.GetString(data, currentOffset, labelLen);
            parts.Add(label);
            currentOffset += labelLen;
        }

        if (newOffset == -1) newOffset = currentOffset;

        return parts.Count > 0 ? string.Join('.', parts) : "";
    }

    private static ushort ReadUInt16(byte[] data, int offset)
    {
        return (ushort)((data[offset] << 8) | data[offset + 1]);
    }

    private static uint ReadUInt32(byte[] data, int offset)
    {
        return (uint)((data[offset] << 24) | (data[offset + 1] << 16) |
                       (data[offset + 2] << 8) | data[offset + 3]);
    }
}
