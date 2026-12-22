package com.eliyardo.omnia.service

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.util.Log
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.nio.ByteBuffer

object VpnNetworkUtils {
    private const val TAG = "VpnNetworkUtils"

    /**
     * Returns CIDR subnets belonging to active non-VPN physical networks (Wi-Fi/Ethernet/Cellular).
     * Explicitly ignores `TRANSPORT_VPN` so live `tun0` handoffs never exclude the VPN subnet itself.
     */
    fun getActiveLocalSubnets(context: Context, ipv6Only: Boolean? = null): List<String> {
        val result = linkedSetOf<String>()
        try {
            val cm = context.getSystemService(ConnectivityManager::class.java) ?: return emptyList()
            val candidateNetworks = buildList {
                cm.activeNetwork?.let { add(it) }
                @Suppress("DEPRECATION")
                for (net in cm.allNetworks) {
                    if (net !in this) add(net)
                }
            }
            val selectedNet = candidateNetworks.firstOrNull { net ->
                val caps = cm.getNetworkCapabilities(net) ?: return@firstOrNull false
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            } ?: candidateNetworks.firstOrNull { net ->
                val caps = cm.getNetworkCapabilities(net) ?: return@firstOrNull false
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            } ?: return emptyList()

            val linkProps = cm.getLinkProperties(selectedNet) ?: return emptyList()
            for (la in linkProps.linkAddresses) {
                val addr = la.address
                val prefix = la.prefixLength
                if (addr is Inet4Address && !addr.isLoopbackAddress && ipv6Only != true) {
                    if (prefix <= 0 || prefix > 32) continue
                    val ipInt = ByteBuffer.wrap(addr.address).int
                    val mask = -1 shl (32 - prefix)
                    val netInt = ipInt and mask
                    val netAddr = InetAddress.getByAddress(
                        ByteBuffer.allocate(4).putInt(netInt).array()
                    ).hostAddress
                    if (netAddr != null) {
                        result.add("$netAddr/$prefix")
                    }
                } else if (addr is Inet6Address && addr.isLinkLocalAddress && ipv6Only != false) {
                    result.add("fe80::/10")
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed inspecting local subnets for LAN bypass", e)
        }
        return result.toList()
    }
}
