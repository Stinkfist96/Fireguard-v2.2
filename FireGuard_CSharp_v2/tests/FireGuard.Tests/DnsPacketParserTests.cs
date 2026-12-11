using System.Net;
using FireGuard.Services;
using Xunit;

namespace FireGuard.Tests;

public class DnsPacketParserTests
{
    private static byte[] CreateDnsQuery(ushort id, string domain, DnsRecordType type)
    {
        var msg = new DnsMessage
        {
            Id = id,
            IsResponse = false,
            RecursionDesired = true
        };
        msg.Questions.Add(new DnsQuestion
        {
            Name = domain,
            Type = type,
            RawType = (ushort)type,
            Class = 1 // IN
        });

        return DnsPacketParser.ToWire(msg);
    }

    [Fact]
    public void Parse_StandardAQuery_ParsesCorrectly()
    {
        byte[] wire = CreateDnsQuery(0x1234, "digikala.com", DnsRecordType.A);

        bool success = DnsPacketParser.TryParse(wire, out var parsed);
        Assert.True(success);
        Assert.NotNull(parsed);
        Assert.Equal(0x1234, parsed.Id);
        Assert.False(parsed.IsResponse);
        Assert.True(parsed.RecursionDesired);
        Assert.Single(parsed.Questions);
        Assert.Equal("digikala.com", parsed.Questions[0].Name);
        Assert.Equal(DnsRecordType.A, parsed.Questions[0].Type);
        Assert.Equal(1, parsed.Questions[0].Class);
    }

    [Fact]
    public void Parse_AaaaQuery_ParsesCorrectly()
    {
        byte[] wire = CreateDnsQuery(0x5678, "google.com", DnsRecordType.AAAA);

        bool success = DnsPacketParser.TryParse(wire, out var parsed);
        Assert.True(success);
        Assert.NotNull(parsed);
        Assert.Equal(0x5678, parsed.Id);
        Assert.Single(parsed.Questions);
        Assert.Equal("google.com", parsed.Questions[0].Name);
        Assert.Equal(DnsRecordType.AAAA, parsed.Questions[0].Type);
    }

    [Fact]
    public void BuildEmptyNoErrorResponse_ForAaaaQuery_ReturnsValidEmptyNoError()
    {
        byte[] queryWire = CreateDnsQuery(0xABCD, "example.com", DnsRecordType.AAAA);

        byte[] respWire = DnsPacketParser.BuildEmptyNoErrorResponse(queryWire);

        Assert.NotNull(respWire);
        Assert.True(DnsPacketParser.TryParse(respWire, out var respMsg));
        Assert.NotNull(respMsg);

        Assert.Equal(0xABCD, respMsg.Id);
        Assert.True(respMsg.IsResponse);
        Assert.Equal(DnsResponseCode.NoError, respMsg.ResponseCode);
        Assert.True(respMsg.RecursionAvailable);
        Assert.Single(respMsg.Questions);
        Assert.Equal("example.com", respMsg.Questions[0].Name);
        Assert.Empty(respMsg.Answers);
    }

    [Fact]
    public void BuildNxDomainResponse_ForCanaryDomain_ReturnsNxDomain()
    {
        byte[] queryWire = CreateDnsQuery(0x9999, "use-application-dns.net", DnsRecordType.A);

        byte[] respWire = DnsPacketParser.BuildNxDomainResponse(queryWire);

        Assert.NotNull(respWire);
        Assert.True(DnsPacketParser.TryParse(respWire, out var respMsg));
        Assert.NotNull(respMsg);

        Assert.Equal(0x9999, respMsg.Id);
        Assert.True(respMsg.IsResponse);
        Assert.Equal(DnsResponseCode.NxDomain, respMsg.ResponseCode);
        Assert.Single(respMsg.Questions);
        Assert.Equal("use-application-dns.net", respMsg.Questions[0].Name);
        Assert.Empty(respMsg.Answers);
    }

    [Fact]
    public void BuildARecordResponse_ForStaticHost_ReturnsAccurateAnswer()
    {
        byte[] queryWire = CreateDnsQuery(0x7777, "dns.google", DnsRecordType.A);
        var expectedIp = IPAddress.Parse("8.8.8.8");

        byte[] respWire = DnsPacketParser.BuildARecordResponse(queryWire, expectedIp, ttl: 3600);

        Assert.NotNull(respWire);
        Assert.True(DnsPacketParser.TryParse(respWire, out var respMsg));
        Assert.NotNull(respMsg);

        Assert.Equal(0x7777, respMsg.Id);
        Assert.True(respMsg.IsResponse);
        Assert.True(respMsg.AuthoritativeAnswer);
        Assert.Equal(DnsResponseCode.NoError, respMsg.ResponseCode);
        Assert.Single(respMsg.Questions);
        Assert.Equal("dns.google", respMsg.Questions[0].Name);

        Assert.Single(respMsg.Answers);
        var ans = respMsg.Answers[0];
        Assert.Equal("dns.google", ans.Name);
        Assert.Equal(DnsRecordType.A, ans.Type);
        Assert.Equal(3600u, ans.Ttl);
        Assert.Equal(expectedIp, ans.IpAddress);

        var extractedIps = DnsPacketParser.ExtractIPv4Addresses(respMsg);
        Assert.Single(extractedIps);
        Assert.Equal("8.8.8.8", extractedIps[0]);
    }

    [Fact]
    public void BuildServFailResponse_ReturnsServFailRCode()
    {
        byte[] queryWire = CreateDnsQuery(0x4321, "failed-domain.com", DnsRecordType.A);

        byte[] respWire = DnsPacketParser.BuildServFailResponse(queryWire);

        Assert.True(DnsPacketParser.TryParse(respWire, out var respMsg));
        Assert.NotNull(respMsg);
        Assert.Equal(0x4321, respMsg.Id);
        Assert.True(respMsg.IsResponse);
        Assert.Equal(DnsResponseCode.ServFail, respMsg.ResponseCode);
        Assert.Empty(respMsg.Answers);
    }

    [Fact]
    public void TransactionId_GetAndSet_OperatesInPlaceCorrectly()
    {
        byte[] queryWire = CreateDnsQuery(0x1111, "test.org", DnsRecordType.A);

        Assert.Equal(0x1111, DnsPacketParser.GetTransactionId(queryWire));

        DnsPacketParser.SetTransactionId(queryWire, 0x8888);
        Assert.Equal(0x8888, DnsPacketParser.GetTransactionId(queryWire));
        Assert.Equal(0x88, queryWire[0]);
        Assert.Equal(0x88, queryWire[1]);
    }

    [Fact]
    public void ExtractIPv4Addresses_HandlesMultipleAAndCnames()
    {
        var msg = new DnsMessage
        {
            Id = 1,
            IsResponse = true,
            ResponseCode = DnsResponseCode.NoError
        };
        msg.Questions.Add(new DnsQuestion { Name = "api.digikala.com", Type = DnsRecordType.A });

        // CNAME record: api.digikala.com -> edge.digikala.com
        msg.Answers.Add(new DnsResourceRecord
        {
            Name = "api.digikala.com",
            Type = DnsRecordType.CNAME,
            TargetName = "edge.digikala.com",
            Ttl = 300
        });

        // A record 1: edge.digikala.com -> 185.143.232.1
        msg.Answers.Add(new DnsResourceRecord
        {
            Name = "edge.digikala.com",
            Type = DnsRecordType.A,
            IpAddress = IPAddress.Parse("185.143.232.1"),
            Ttl = 300
        });

        // A record 2: edge.digikala.com -> 185.143.232.2
        msg.Answers.Add(new DnsResourceRecord
        {
            Name = "edge.digikala.com",
            Type = DnsRecordType.A,
            IpAddress = IPAddress.Parse("185.143.232.2"),
            Ttl = 300
        });

        var ips = DnsPacketParser.ExtractIPv4Addresses(msg);
        Assert.Equal(2, ips.Count);
        Assert.Contains("185.143.232.1", ips);
        Assert.Contains("185.143.232.2", ips);
    }

    [Fact]
    public void PointerLoop_MalformedPacket_SafelyTerminatesWithoutHanging()
    {
        // Construct packet where compression pointer points back to itself (offset 12)
        // Header: 12 bytes
        var malformed = new byte[14];
        malformed[0] = 0x01; malformed[1] = 0x02; // ID
        malformed[4] = 0x00; malformed[5] = 0x01; // QDCOUNT = 1
        // Offset 12: pointer to offset 12 (0xC00C)
        malformed[12] = 0xC0;
        malformed[13] = 0x0C;

        bool success = DnsPacketParser.TryParse(malformed, out var msg);
        // Must fail gracefully due to pointer loop detection, NOT crash or hang indefinitely!
        Assert.False(success);
        Assert.Null(msg);
    }

    [Fact]
    public void MalformedPackets_SafelyHandled()
    {
        // Truncated packet (< 12 bytes)
        Assert.False(DnsPacketParser.TryParse(new byte[5], out _));
        Assert.False(DnsPacketParser.TryParse(null, out _));
        Assert.False(DnsPacketParser.TryParse(Array.Empty<byte>(), out _));

        // Label length points past end of buffer
        var badLabel = new byte[15];
        badLabel[4] = 0x00; badLabel[5] = 0x01; // QDCOUNT = 1
        badLabel[12] = 0x20; // Label length 32, but only 2 bytes remaining
        Assert.False(DnsPacketParser.TryParse(badLabel, out _));

        // Pointer pointing into header (< 12 bytes)
        var badHeaderPointer = new byte[14];
        badHeaderPointer[4] = 0x00; badHeaderPointer[5] = 0x01; // QDCOUNT = 1
        badHeaderPointer[12] = 0xC0;
        badHeaderPointer[13] = 0x04; // Points to offset 4 (inside header!)
        Assert.False(DnsPacketParser.TryParse(badHeaderPointer, out _));

        // Builders handle empty or null wire safely
        Assert.Empty(DnsPacketParser.BuildEmptyNoErrorResponse(null!));
        Assert.Empty(DnsPacketParser.BuildNxDomainResponse(new byte[3]));
        Assert.Empty(DnsPacketParser.BuildServFailResponse(Array.Empty<byte>()));
        Assert.Empty(DnsPacketParser.BuildARecordResponse(new byte[5], IPAddress.Parse("1.2.3.4")));
    }

    [Fact]
    public void ExtractIPv4Addresses_FallsBackToAdditionalsWhenAnswersEmpty()
    {
        var msg = new DnsMessage { Id = 1, IsResponse = true };
        msg.Additionals.Add(new DnsResourceRecord
        {
            Name = "ns1.example.com",
            Type = DnsRecordType.A,
            IpAddress = IPAddress.Parse("198.51.100.1")
        });

        var ips = DnsPacketParser.ExtractIPv4Addresses(msg);
        Assert.Single(ips);
        Assert.Equal("198.51.100.1", ips[0]);
    }

    [Fact]
    public void ExtractIPv4Addresses_CnameChainWithInjectedRecords_FiltersToxicAndGlueRecords()
    {
        var msg = new DnsMessage { Id = 1, IsResponse = true };
        msg.Questions.Add(new DnsQuestion { Name = "digikala.com", Type = DnsRecordType.A });

        // CNAME 1: digikala.com -> edge.digikala.com
        msg.Answers.Add(new DnsResourceRecord
        {
            Name = "digikala.com",
            Type = DnsRecordType.CNAME,
            TargetName = "edge.digikala.com"
        });

        // Valid A: edge.digikala.com -> 185.143.232.1
        msg.Answers.Add(new DnsResourceRecord
        {
            Name = "edge.digikala.com",
            Type = DnsRecordType.A,
            IpAddress = IPAddress.Parse("185.143.232.1")
        });

        // Poisoned / unrelated A record: evil-attacker.com -> 6.6.6.6
        msg.Answers.Add(new DnsResourceRecord
        {
            Name = "evil-attacker.com",
            Type = DnsRecordType.A,
            IpAddress = IPAddress.Parse("6.6.6.6")
        });

        // Unrequested nameserver glue in Additionals: ns1.upstream.com -> 8.8.8.8
        msg.Additionals.Add(new DnsResourceRecord
        {
            Name = "ns1.upstream.com",
            Type = DnsRecordType.A,
            IpAddress = IPAddress.Parse("8.8.8.8")
        });

        var ips = DnsPacketParser.ExtractIPv4Addresses(msg);

        // MUST contain ONLY 185.143.232.1! 6.6.6.6 and 8.8.8.8 MUST be rejected!
        Assert.Single(ips);
        Assert.Equal("185.143.232.1", ips[0]);
        Assert.DoesNotContain("6.6.6.6", ips);
        Assert.DoesNotContain("8.8.8.8", ips);
    }

    [Fact]
    public void TryParse_Rfc1035LabelLengthExceeded_ReturnsFalse()
    {
        // Construct packet with label length = 64 (RFC 1035 max is 63)
        var wire = new byte[80];
        wire[0] = 0x12; wire[1] = 0x34; // ID
        wire[4] = 0x00; wire[5] = 0x01; // QDCOUNT = 1
        wire[12] = 64; // Label length 64 (illegal per RFC 1035!)

        bool success = DnsPacketParser.TryParse(wire, out var msg);
        Assert.False(success);
        Assert.Null(msg);
    }

    [Fact]
    public void TryParse_Rfc1035ReservedPointerBits_ReturnsFalse()
    {
        // High bits 0b01xxxxxx (0x40) or 0b10xxxxxx (0x80) are reserved in RFC 1035
        var wire = new byte[20];
        wire[0] = 0x12; wire[1] = 0x34; // ID
        wire[4] = 0x00; wire[5] = 0x01; // QDCOUNT = 1
        wire[12] = 0x80; // Reserved bits 10xxxxxx

        bool success = DnsPacketParser.TryParse(wire, out var msg);
        Assert.False(success);
        Assert.Null(msg);
    }

    [Fact]
    public void BuildARecordResponse_Ipv4MappedIpv6_MapsCorrectly()
    {
        byte[] queryWire = CreateDnsQuery(0x7890, "mapped.test", DnsRecordType.A);
        var mappedIp = IPAddress.Parse("192.168.1.1").MapToIPv6();

        byte[] respWire = DnsPacketParser.BuildARecordResponse(queryWire, mappedIp);
        Assert.NotEmpty(respWire);

        var msg = DnsPacketParser.Parse(respWire);
        Assert.Single(msg.Answers);
        Assert.Equal(IPAddress.Parse("192.168.1.1"), msg.Answers[0].IpAddress);
        Assert.Equal(DnsRecordType.A, msg.Answers[0].Type);
    }

    [Fact]
    public void Builders_CorruptQuestionSection_SafelyReturnsEmpty()
    {
        // Wire packet with QDCOUNT=1 but question section truncated/corrupted
        var badWire = new byte[14];
        badWire[0] = 0x01; badWire[1] = 0x02;
        badWire[4] = 0x00; badWire[5] = 0x01; // QDCOUNT = 1
        badWire[12] = 0x20; // Label length 32, but only 1 byte follows!

        Assert.Empty(DnsPacketParser.BuildEmptyNoErrorResponse(badWire));
        Assert.Empty(DnsPacketParser.BuildNxDomainResponse(badWire));
        Assert.Empty(DnsPacketParser.BuildServFailResponse(badWire));
        Assert.Empty(DnsPacketParser.BuildARecordResponse(badWire, IPAddress.Parse("8.8.8.8")));
    }
}
