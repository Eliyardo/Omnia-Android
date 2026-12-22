#include "dns_shim_utils.h"

#include <cassert>
#include <cstdint>
#include <iostream>
#include <vector>

using namespace omnia::dns_shim;

static std::vector<uint8_t> makeQueryPacket(
    uint8_t ihlWords,
    uint8_t flagsByte,
    uint8_t fragOffsetByte,
    uint8_t proto,
    const uint8_t dstIp[4],
    uint16_t srcPort,
    uint16_t dstPort,
    size_t payloadLen
) {
    size_t ihl = static_cast<size_t>(ihlWords) * 4;
    size_t udpLen = 8 + payloadLen;
    size_t totalLen = ihl + udpLen;
    std::vector<uint8_t> pkt(totalLen, 0);
    pkt[0] = static_cast<uint8_t>(0x40 | (ihlWords & 0x0F));
    pkt[2] = static_cast<uint8_t>((totalLen >> 8) & 0xFF);
    pkt[3] = static_cast<uint8_t>(totalLen & 0xFF);
    pkt[6] = flagsByte;
    pkt[7] = fragOffsetByte;
    pkt[8] = 64;
    pkt[9] = proto;
    pkt[12] = 10; pkt[13] = 8; pkt[14] = 0; pkt[15] = 2;
    pkt[16] = dstIp[0]; pkt[17] = dstIp[1]; pkt[18] = dstIp[2]; pkt[19] = dstIp[3];
    pkt[ihl] = static_cast<uint8_t>((srcPort >> 8) & 0xFF);
    pkt[ihl + 1] = static_cast<uint8_t>(srcPort & 0xFF);
    pkt[ihl + 2] = static_cast<uint8_t>((dstPort >> 8) & 0xFF);
    pkt[ihl + 3] = static_cast<uint8_t>(dstPort & 0xFF);
    pkt[ihl + 4] = static_cast<uint8_t>((udpLen >> 8) & 0xFF);
    pkt[ihl + 5] = static_cast<uint8_t>(udpLen & 0xFF);
    return pkt;
}

static std::vector<uint8_t> makeTcpPacket(
    const uint8_t dstIp[4],
    uint16_t srcPort,
    uint16_t dstPort,
    uint8_t tcpFlags,
    uint32_t seq,
    uint32_t ack
) {
    constexpr size_t totalLen = 40;
    std::vector<uint8_t> pkt(totalLen, 0);
    pkt[0] = 0x45;
    pkt[2] = 0; pkt[3] = 40;
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12] = 10; pkt[13] = 8; pkt[14] = 0; pkt[15] = 2;
    pkt[16] = dstIp[0]; pkt[17] = dstIp[1]; pkt[18] = dstIp[2]; pkt[19] = dstIp[3];
    pkt[20] = static_cast<uint8_t>((srcPort >> 8) & 0xFF);
    pkt[21] = static_cast<uint8_t>(srcPort & 0xFF);
    pkt[22] = static_cast<uint8_t>((dstPort >> 8) & 0xFF);
    pkt[23] = static_cast<uint8_t>(dstPort & 0xFF);
    pkt[24] = static_cast<uint8_t>((seq >> 24) & 0xFF);
    pkt[25] = static_cast<uint8_t>((seq >> 16) & 0xFF);
    pkt[26] = static_cast<uint8_t>((seq >> 8) & 0xFF);
    pkt[27] = static_cast<uint8_t>(seq & 0xFF);
    pkt[28] = static_cast<uint8_t>((ack >> 24) & 0xFF);
    pkt[29] = static_cast<uint8_t>((ack >> 16) & 0xFF);
    pkt[30] = static_cast<uint8_t>((ack >> 8) & 0xFF);
    pkt[31] = static_cast<uint8_t>(ack & 0xFF);
    pkt[32] = 0x50;
    pkt[33] = tcpFlags;
    return pkt;
}

static uint16_t onesComplementSum(const uint8_t* data, size_t len, uint32_t initial = 0) {
    uint32_t sum = initial;
    for (size_t i = 0; i + 1 < len; i += 2) {
        sum += (static_cast<uint32_t>(data[i]) << 8) | data[i + 1];
    }
    if (len & 1) {
        sum += static_cast<uint32_t>(data[len - 1]) << 8;
    }
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return static_cast<uint16_t>(sum);
}

static uint16_t verifyTransportSum(const uint8_t* pkt, size_t ihl, size_t segLen, uint8_t proto) {
    uint32_t pseudo = 0;
    for (size_t i = 12; i < 20; i += 2) {
        pseudo += (static_cast<uint32_t>(pkt[i]) << 8) | pkt[i + 1];
    }
    pseudo += proto;
    pseudo += static_cast<uint32_t>(segLen);
    return onesComplementSum(pkt + ihl, segLen, pseudo);
}

int main() {
    constexpr uint8_t kGoodIp[4] = {198, 18, 0, 53};
    constexpr uint8_t kOtherIp[4] = {1, 1, 1, 1};
    size_t off = 0, plen = 0;

    // 1. Valid query with DF bit set and trailing padding beyond totalLen
    auto valid = makeQueryPacket(5, 0x40, 0x00, 17, kGoodIp, 53001, 53, 17);
    assert(isInterceptedDnsPacket(valid.data(), static_cast<std::ptrdiff_t>(valid.size()), off, plen));
    assert(off == 28 && plen == 17);
    assert(isPacketToInterceptIp(valid.data(), static_cast<std::ptrdiff_t>(valid.size())));

    auto padded = valid;
    padded.push_back(0xDE);
    padded.push_back(0xAD);
    assert(isInterceptedDnsPacket(padded.data(), static_cast<std::ptrdiff_t>(padded.size()), off, plen));
    assert(off == 28 && plen == 17);

    // 2. Valid query with IPv4 options (IHL=6 -> 24 bytes)
    auto withOpts = makeQueryPacket(6, 0x40, 0x00, 17, kGoodIp, 53002, 53, 12);
    assert(isInterceptedDnsPacket(withOpts.data(), static_cast<std::ptrdiff_t>(withOpts.size()), off, plen));
    assert(off == 32 && plen == 12);

    // 3. Reject fragments, TCP, wrong IP, wrong port, short payload, and malformed lengths
    auto fragMf = makeQueryPacket(5, 0x20, 0x00, 17, kGoodIp, 53001, 53, 16);
    assert(!isInterceptedDnsPacket(fragMf.data(), static_cast<std::ptrdiff_t>(fragMf.size()), off, plen));
    assert(isPacketToInterceptIp(fragMf.data(), static_cast<std::ptrdiff_t>(fragMf.size())));

    auto fragOff = makeQueryPacket(5, 0x00, 0x08, 17, kGoodIp, 53001, 53, 16);
    assert(!isInterceptedDnsPacket(fragOff.data(), static_cast<std::ptrdiff_t>(fragOff.size()), off, plen));

    auto tcp = makeTcpPacket(kGoodIp, 53001, 53, 0x02, 1000, 0);
    assert(!isInterceptedDnsPacket(tcp.data(), static_cast<std::ptrdiff_t>(tcp.size()), off, plen));
    assert(isInterceptedTcpDnsPacket(tcp.data(), static_cast<std::ptrdiff_t>(tcp.size())));

    auto wrongIp = makeQueryPacket(5, 0x00, 0x00, 17, kOtherIp, 53001, 53, 16);
    assert(!isInterceptedDnsPacket(wrongIp.data(), static_cast<std::ptrdiff_t>(wrongIp.size()), off, plen));
    assert(!isPacketToInterceptIp(wrongIp.data(), static_cast<std::ptrdiff_t>(wrongIp.size())));

    auto wrongPort = makeQueryPacket(5, 0x00, 0x00, 17, kGoodIp, 53001, 5353, 16);
    assert(!isInterceptedDnsPacket(wrongPort.data(), static_cast<std::ptrdiff_t>(wrongPort.size()), off, plen));

    auto shortDns = makeQueryPacket(5, 0x00, 0x00, 17, kGoodIp, 53001, 53, 8);
    assert(!isInterceptedDnsPacket(shortDns.data(), static_cast<std::ptrdiff_t>(shortDns.size()), off, plen));

    auto truncated = valid;
    truncated.pop_back();
    assert(!isInterceptedDnsPacket(truncated.data(), static_cast<std::ptrdiff_t>(truncated.size()), off, plen));

    // totalLen < ihl + 8
    auto badTotalSmall = valid;
    badTotalSmall[2] = 0; badTotalSmall[3] = 27;
    assert(!isInterceptedDnsPacket(badTotalSmall.data(), static_cast<std::ptrdiff_t>(badTotalSmall.size()), off, plen));

    // udpLen < 8
    auto badUdpSmall = valid;
    badUdpSmall[24] = 0; badUdpSmall[25] = 7;
    assert(!isInterceptedDnsPacket(badUdpSmall.data(), static_cast<std::ptrdiff_t>(badUdpSmall.size()), off, plen));

    // ihl + udpLen > totalLen
    auto badUdpOverflow = valid;
    badUdpOverflow[24] = 0; badUdpOverflow[25] = 30;
    assert(!isInterceptedDnsPacket(badUdpOverflow.data(), static_cast<std::ptrdiff_t>(badUdpOverflow.size()), off, plen));

    // ihl < 5
    auto badIhl = valid;
    badIhl[0] = 0x44;
    assert(!isInterceptedDnsPacket(badIhl.data(), static_cast<std::ptrdiff_t>(badIhl.size()), off, plen));
    assert(!isPacketToInterceptIp(badIhl.data(), static_cast<std::ptrdiff_t>(badIhl.size())));

    assert(!isInterceptedDnsPacket(nullptr, 100, off, plen));

    // 4. buildIpv4UdpReply swaps IPs/ports, strips options, produces exact IPv4 + odd-length UDP checksums
    std::vector<uint8_t> oddResp(15, 0xAB);
    auto reply = buildIpv4UdpReply(withOpts, oddResp);
    assert(reply.size() == 20 + 8 + 15);
    assert(reply[0] == 0x45);
    assert(reply[12] == 198 && reply[13] == 18 && reply[14] == 0 && reply[15] == 53);
    assert(reply[16] == 10 && reply[17] == 8 && reply[18] == 0 && reply[19] == 2);
    uint16_t rSrcPort = static_cast<uint16_t>((reply[20] << 8) | reply[21]);
    uint16_t rDstPort = static_cast<uint16_t>((reply[22] << 8) | reply[23]);
    assert(rSrcPort == 53 && rDstPort == 53002);
    assert(onesComplementSum(reply.data(), 20) == 0xFFFF);
    assert(verifyTransportSum(reply.data(), 20, 8 + 15, 17) == 0xFFFF);
    uint16_t rUdpSum = static_cast<uint16_t>((reply[26] << 8) | reply[27]);
    assert(rUdpSum != 0);

    // 5. Reject non-IPv4 version in buildIpv4UdpReply
    auto ipv6Pkt = valid;
    ipv6Pkt[0] = 0x65;
    assert(buildIpv4UdpReply(ipv6Pkt, oddResp).empty());

    // 6. RFC 768 zero checksum maps to 0xFFFF
    std::vector<uint8_t> zeroProbe(20 + 8 + 2, 0);
    zeroProbe[0] = 0x45;
    zeroProbe[9] = 17;
    uint16_t partial = computeIpv4UdpChecksum(zeroProbe.data(), 20, 10);
    zeroProbe[28] = static_cast<uint8_t>((partial >> 8) & 0xFF);
    zeroProbe[29] = static_cast<uint8_t>(partial & 0xFF);
    assert(computeIpv4UdpChecksum(zeroProbe.data(), 20, 10) == 0xFFFF);

    // 7. TCP RST reply for TCP/53 retries (SYN -> RST+ACK, ACK -> RST, RST -> empty)
    auto synRst = buildIpv4TcpRstReply(tcp);
    assert(synRst.size() == 40);
    assert(synRst[33] == 0x14); // RST | ACK
    assert(onesComplementSum(synRst.data(), 20) == 0xFFFF);
    assert(verifyTransportSum(synRst.data(), 20, 20, 6) == 0xFFFF);
    uint32_t rstAck = (static_cast<uint32_t>(synRst[28]) << 24) |
                      (static_cast<uint32_t>(synRst[29]) << 16) |
                      (static_cast<uint32_t>(synRst[30]) << 8) |
                      static_cast<uint32_t>(synRst[31]);
    assert(rstAck == 1001U);

    auto ackPkt = makeTcpPacket(kGoodIp, 53001, 53, 0x10, 500, 777);
    auto ackRst = buildIpv4TcpRstReply(ackPkt);
    assert(ackRst.size() == 40);
    assert(ackRst[33] == 0x04); // RST only
    assert(verifyTransportSum(ackRst.data(), 20, 20, 6) == 0xFFFF);
    uint32_t rstSeq = (static_cast<uint32_t>(ackRst[24]) << 24) |
                      (static_cast<uint32_t>(ackRst[25]) << 16) |
                      (static_cast<uint32_t>(ackRst[26]) << 8) |
                      static_cast<uint32_t>(ackRst[27]);
    assert(rstSeq == 777U);

    auto incomingRst = makeTcpPacket(kGoodIp, 53001, 53, 0x04, 1, 0);
    assert(buildIpv4TcpRstReply(incomingRst).empty());

    // 8. Synthetic DNS error replies (SERVFAIL and TC=1)
    std::vector<uint8_t> dnsQuery = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
        0x00, 0x01, 0x00, 0x01
    };
    auto servfail = buildDnsErrorReply(dnsQuery.data(), dnsQuery.size(), 2, false);
    assert(servfail.size() == dnsQuery.size());
    assert(servfail[0] == 0x12 && servfail[1] == 0x34);
    assert((servfail[2] & 0x83) == 0x81); // QR=1, TC=0, RD=1
    assert((servfail[3] & 0x8F) == 0x82); // RA=1, SERVFAIL=2

    auto tcReply = buildDnsErrorReply(dnsQuery.data(), dnsQuery.size(), 0, true);
    assert((tcReply[2] & 0x82) == 0x82); // QR=1, TC=1

    // 9. Oversize response and short request rejected cleanly
    std::vector<uint8_t> tooBig(70000, 0);
    assert(buildIpv4UdpReply(valid, tooBig).empty());
    assert(buildIpv4UdpReply(std::vector<uint8_t>(10, 0), oddResp).empty());

    std::cout << "All dns_shim_utils native tests PASSED\n";
    return 0;
}
