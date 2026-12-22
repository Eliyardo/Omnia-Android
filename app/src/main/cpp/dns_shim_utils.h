/*
 * dns_shim_utils.h - Pure, dependency-free IPv4/UDP/TCP DNS shim packet helpers.
 * Shared between TunnelEngine and standalone host C++ unit tests (ASAN/UBSAN).
 */
#ifndef OMNIA_DNS_SHIM_UTILS_H
#define OMNIA_DNS_SHIM_UTILS_H

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace omnia::dns_shim {

constexpr uint8_t kTunDnsInterceptIp[4] = {198, 18, 0, 53};
constexpr uint16_t kDnsPort = 53;
constexpr size_t kMaxIpv4UdpDnsPayload = 65535 - 20 - 8; // 65507 bytes

inline uint16_t computeIpv4Checksum(const uint8_t* hdr, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) {
        sum += (static_cast<uint32_t>(hdr[i]) << 8) | hdr[i + 1];
    }
    if (len & 1) {
        sum += static_cast<uint32_t>(hdr[len - 1]) << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum);
}

inline uint16_t computeTransportChecksum(const uint8_t* pkt, size_t ihl, size_t transportLen, uint8_t proto) {
    uint32_t sum = 0;
    // IPv4 pseudo-header: src IP (4), dst IP (4), zero + proto, transport length (2)
    for (size_t i = 12; i < 20; i += 2) {
        sum += (static_cast<uint32_t>(pkt[i]) << 8) | pkt[i + 1];
    }
    sum += static_cast<uint32_t>(proto);
    sum += static_cast<uint32_t>(transportLen);

    const uint8_t* seg = pkt + ihl;
    for (size_t i = 0; i + 1 < transportLen; i += 2) {
        sum += (static_cast<uint32_t>(seg[i]) << 8) | seg[i + 1];
    }
    if (transportLen & 1) {
        sum += static_cast<uint32_t>(seg[transportLen - 1]) << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    uint16_t result = static_cast<uint16_t>(~sum);
    if (proto == 17 && result == 0) {
        // RFC 768: UDP 0x0000 means "no checksum"; transmit 0xFFFF instead
        return 0xFFFF;
    }
    return result;
}

inline uint16_t computeIpv4UdpChecksum(const uint8_t* pkt, size_t ihl, size_t udpLen) {
    return computeTransportChecksum(pkt, ihl, udpLen, 17);
}

inline uint16_t computeIpv4TcpChecksum(const uint8_t* pkt, size_t ihl, size_t tcpLen) {
    return computeTransportChecksum(pkt, ihl, tcpLen, 6);
}

inline bool isPacketToInterceptIp(const uint8_t* pkt, std::ptrdiff_t len) {
    if (!pkt || len < 20) return false;
    if ((pkt[0] >> 4) != 4) return false;
    size_t ihl = static_cast<size_t>(pkt[0] & 0x0F) * 4;
    if (ihl < 20 || len < static_cast<std::ptrdiff_t>(ihl)) return false;
    return std::memcmp(pkt + 16, kTunDnsInterceptIp, 4) == 0;
}

inline bool isInterceptedDnsPacket(const uint8_t* pkt, std::ptrdiff_t len, size_t& payloadOffset, size_t& payloadLen) {
    if (!pkt || len < 28) return false;
    if ((pkt[0] >> 4) != 4) return false;
    size_t ihl = static_cast<size_t>(pkt[0] & 0x0F) * 4;
    if (ihl < 20 || len < static_cast<std::ptrdiff_t>(ihl + 8)) return false;
    uint16_t totalLen = (static_cast<uint16_t>(pkt[2]) << 8) | pkt[3];
    if (totalLen < ihl + 8 || static_cast<std::ptrdiff_t>(totalLen) > len) return false;
    if ((pkt[6] & 0x3F) != 0 || pkt[7] != 0) return false; // Ignore IPv4 fragments (MF or offset)
    if (pkt[9] != 17) return false; // UDP
    if (std::memcmp(pkt + 16, kTunDnsInterceptIp, 4) != 0) return false;
    uint16_t dstPort = (static_cast<uint16_t>(pkt[ihl + 2]) << 8) | pkt[ihl + 3];
    if (dstPort != kDnsPort) return false;
    uint16_t udpLen = (static_cast<uint16_t>(pkt[ihl + 4]) << 8) | pkt[ihl + 5];
    if (udpLen < 8 || static_cast<size_t>(ihl + udpLen) > totalLen) return false;
    payloadOffset = ihl + 8;
    payloadLen = udpLen - 8;
    return payloadLen >= 12;
}

inline bool isInterceptedTcpDnsPacket(const uint8_t* pkt, std::ptrdiff_t len) {
    if (!pkt || len < 40) return false;
    if ((pkt[0] >> 4) != 4) return false;
    size_t ihl = static_cast<size_t>(pkt[0] & 0x0F) * 4;
    if (ihl < 20 || len < static_cast<std::ptrdiff_t>(ihl + 20)) return false;
    uint16_t totalLen = (static_cast<uint16_t>(pkt[2]) << 8) | pkt[3];
    if (totalLen < ihl + 20 || static_cast<std::ptrdiff_t>(totalLen) > len) return false;
    if ((pkt[6] & 0x3F) != 0 || pkt[7] != 0) return false;
    if (pkt[9] != 6) return false; // TCP
    if (std::memcmp(pkt + 16, kTunDnsInterceptIp, 4) != 0) return false;
    size_t tcpDataOff = static_cast<size_t>((pkt[ihl + 12] >> 4) & 0x0F) * 4;
    if (tcpDataOff < 20 || ihl + tcpDataOff > totalLen) return false;
    uint16_t dstPort = (static_cast<uint16_t>(pkt[ihl + 2]) << 8) | pkt[ihl + 3];
    return dstPort == kDnsPort;
}

inline std::vector<uint8_t> buildIpv4UdpReply(const std::vector<uint8_t>& reqPkt,
                                              const std::vector<uint8_t>& dnsResp) {
    if (reqPkt.size() < 28) return {};
    if ((reqPkt[0] >> 4) != 4) return {};
    constexpr size_t ihl = 20;
    size_t reqIhl = static_cast<size_t>(reqPkt[0] & 0x0F) * 4;
    if (reqIhl < 20 || reqPkt.size() < reqIhl + 8) return {};

    uint16_t srcPort = (static_cast<uint16_t>(reqPkt[reqIhl]) << 8) | reqPkt[reqIhl + 1];
    uint16_t dstPort = (static_cast<uint16_t>(reqPkt[reqIhl + 2]) << 8) | reqPkt[reqIhl + 3];
    size_t udpLen = 8 + dnsResp.size();
    size_t totalLen = ihl + udpLen;
    if (totalLen > 65535) return {};

    std::vector<uint8_t> out(totalLen, 0);
    // IPv4 header
    out[0] = 0x45; // v4, IHL=5 (20 bytes)
    out[1] = 0x00;
    out[2] = static_cast<uint8_t>((totalLen >> 8) & 0xFF);
    out[3] = static_cast<uint8_t>(totalLen & 0xFF);
    out[8] = 64; // TTL
    out[9] = 17; // Protocol: UDP
    std::memcpy(out.data() + 12, reqPkt.data() + 16, 4); // Src = original dst
    std::memcpy(out.data() + 16, reqPkt.data() + 12, 4); // Dst = original src
    uint16_t ipSum = computeIpv4Checksum(out.data(), ihl);
    out[10] = static_cast<uint8_t>((ipSum >> 8) & 0xFF);
    out[11] = static_cast<uint8_t>(ipSum & 0xFF);

    // UDP header with RFC 768 pseudo-header checksum (never transmit 0)
    out[20] = static_cast<uint8_t>((dstPort >> 8) & 0xFF);
    out[21] = static_cast<uint8_t>(dstPort & 0xFF);
    out[22] = static_cast<uint8_t>((srcPort >> 8) & 0xFF);
    out[23] = static_cast<uint8_t>(srcPort & 0xFF);
    out[24] = static_cast<uint8_t>((udpLen >> 8) & 0xFF);
    out[25] = static_cast<uint8_t>(udpLen & 0xFF);

    if (!dnsResp.empty()) {
        std::memcpy(out.data() + 28, dnsResp.data(), dnsResp.size());
    }

    uint16_t udpSum = computeIpv4UdpChecksum(out.data(), ihl, udpLen);
    out[26] = static_cast<uint8_t>((udpSum >> 8) & 0xFF);
    out[27] = static_cast<uint8_t>(udpSum & 0xFF);
    return out;
}

inline std::vector<uint8_t> buildIpv4TcpRstReply(const std::vector<uint8_t>& reqPkt) {
    if (!isInterceptedTcpDnsPacket(reqPkt.data(), static_cast<std::ptrdiff_t>(reqPkt.size()))) {
        return {};
    }
    size_t reqIhl = static_cast<size_t>(reqPkt[0] & 0x0F) * 4;
    uint16_t reqTotalLen = (static_cast<uint16_t>(reqPkt[2]) << 8) | reqPkt[3];
    size_t reqTcpOff = static_cast<size_t>((reqPkt[reqIhl + 12] >> 4) & 0x0F) * 4;
    uint8_t reqFlags = reqPkt[reqIhl + 13];
    if (reqFlags & 0x04) {
        // Never reply with RST to an incoming RST
        return {};
    }

    uint16_t srcPort = (static_cast<uint16_t>(reqPkt[reqIhl]) << 8) | reqPkt[reqIhl + 1];
    uint16_t dstPort = (static_cast<uint16_t>(reqPkt[reqIhl + 2]) << 8) | reqPkt[reqIhl + 3];
    auto readBe32 = [](const uint8_t* p) -> uint32_t {
        return (static_cast<uint32_t>(p[0]) << 24) |
               (static_cast<uint32_t>(p[1]) << 16) |
               (static_cast<uint32_t>(p[2]) << 8) |
               static_cast<uint32_t>(p[3]);
    };
    auto writeBe32 = [](uint8_t* p, uint32_t v) {
        p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
        p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
        p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
        p[3] = static_cast<uint8_t>(v & 0xFF);
    };

    uint32_t reqSeq = readBe32(reqPkt.data() + reqIhl + 4);
    uint32_t reqAck = readBe32(reqPkt.data() + reqIhl + 8);
    uint32_t payloadLen = static_cast<uint32_t>(reqTotalLen - reqIhl - reqTcpOff);
    uint32_t segLen = payloadLen + ((reqFlags & 0x02) ? 1U : 0U) + ((reqFlags & 0x01) ? 1U : 0U);

    uint32_t replySeq = 0;
    uint32_t replyAck = 0;
    uint8_t replyFlags = 0x04; // RST
    if (reqFlags & 0x10) {
        // RFC 793: if ACK is set, reply with RST, SEQ=SEG.ACK
        replySeq = reqAck;
    } else {
        // RFC 793: if ACK is not set, reply with RST+ACK, SEQ=0, ACK=SEG.SEQ+SEG.LEN
        replyFlags |= 0x10;
        replyAck = reqSeq + (segLen == 0 ? 1U : segLen);
    }

    constexpr size_t ihl = 20;
    constexpr size_t tcpLen = 20;
    constexpr size_t totalLen = ihl + tcpLen;
    std::vector<uint8_t> out(totalLen, 0);
    out[0] = 0x45;
    out[2] = static_cast<uint8_t>((totalLen >> 8) & 0xFF);
    out[3] = static_cast<uint8_t>(totalLen & 0xFF);
    out[8] = 64;
    out[9] = 6; // TCP
    std::memcpy(out.data() + 12, reqPkt.data() + 16, 4);
    std::memcpy(out.data() + 16, reqPkt.data() + 12, 4);
    uint16_t ipSum = computeIpv4Checksum(out.data(), ihl);
    out[10] = static_cast<uint8_t>((ipSum >> 8) & 0xFF);
    out[11] = static_cast<uint8_t>(ipSum & 0xFF);

    out[20] = static_cast<uint8_t>((dstPort >> 8) & 0xFF);
    out[21] = static_cast<uint8_t>(dstPort & 0xFF);
    out[22] = static_cast<uint8_t>((srcPort >> 8) & 0xFF);
    out[23] = static_cast<uint8_t>(srcPort & 0xFF);
    writeBe32(out.data() + 24, replySeq);
    writeBe32(out.data() + 28, replyAck);
    out[32] = 0x50; // Data offset = 5 (20 bytes)
    out[33] = replyFlags;
    uint16_t tcpSum = computeIpv4TcpChecksum(out.data(), ihl, tcpLen);
    out[36] = static_cast<uint8_t>((tcpSum >> 8) & 0xFF);
    out[37] = static_cast<uint8_t>(tcpSum & 0xFF);
    return out;
}

inline std::vector<uint8_t> buildDnsErrorReply(const uint8_t* query, size_t queryLen,
                                               uint8_t rcode, bool truncated = false) {
    if (!query || queryLen < 12) return {};
    // Walk at most one question entry safely so the reply mirrors client txId + question
    size_t pos = 12;
    uint16_t qdCount = (static_cast<uint16_t>(query[4]) << 8) | query[5];
    bool validQuestion = false;
    if (qdCount >= 1) {
        size_t qPos = pos;
        while (qPos < queryLen) {
            uint8_t labelLen = query[qPos];
            if (labelLen == 0) {
                qPos++;
                if (qPos + 4 <= queryLen) {
                    pos = qPos + 4;
                    validQuestion = true;
                }
                break;
            }
            if ((labelLen & 0xC0) != 0) break; // Reject pointers in synthetic question echo
            if (labelLen > 63 || qPos + 1 + labelLen >= queryLen) break;
            qPos += 1 + labelLen;
        }
    }
    size_t respLen = validQuestion ? pos : 12;
    std::vector<uint8_t> resp(respLen, 0);
    resp[0] = query[0];
    resp[1] = query[1];
    resp[2] = static_cast<uint8_t>(0x80 | (truncated ? 0x02 : 0x00) | (query[2] & 0x01)); // QR=1, TC, RD
    resp[3] = static_cast<uint8_t>(0x80 | (rcode & 0x0F)); // RA=1, RCODE
    if (validQuestion) {
        resp[4] = 0x00;
        resp[5] = 0x01;
        std::memcpy(resp.data() + 12, query + 12, respLen - 12);
    }
    return resp;
}

} // namespace omnia::dns_shim

#endif // OMNIA_DNS_SHIM_UTILS_H
