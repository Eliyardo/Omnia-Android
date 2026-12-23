package com.eliyardo.omnia.profile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.net.URI

class ProfileUrlFetcherTest {

    @Test
    fun validateHttpsUrl_enforcesHttpsAndRejectsUnsafeUrls() {
        assertNotNull(ProfileUrlFetcher.validateHttpsUrl("https://vpn.example.com/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("http://vpn.example.com/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("file:///etc/passwd"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://user:pass@vpn.example.com/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://vpn.example.com/bad url.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://127.0.0.1/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://10.0.0.1/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://192.168.1.1/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://172.16.0.1/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://169.254.169.254/latest/meta-data"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://100.64.0.1/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://[::1]/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://[fc00::1]/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://198.18.0.1/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://192.0.0.1/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://255.255.255.255/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://[64:ff9b::1]/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://[2002::1]/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://[2001::1]/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://[::127.0.0.1]/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://2130706433/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://0x7f000001/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl("https://0177.0.0.1/client.ovpn"))
        assertNull(ProfileUrlFetcher.validateHttpsUrl(""))
    }

    @Test
    fun deriveFileName_sanitizesAndAppendsExtension() {
        assertEquals("office.ovpn", ProfileUrlFetcher.deriveFileName(URI("https://vpn.example.com/configs/office.ovpn")))
        assertEquals("home.ovpn", ProfileUrlFetcher.deriveFileName(URI("https://vpn.example.com/download/home")))
        assertEquals("vpn.example.com.ovpn", ProfileUrlFetcher.deriveFileName(URI("https://vpn.example.com/")))
    }
}
