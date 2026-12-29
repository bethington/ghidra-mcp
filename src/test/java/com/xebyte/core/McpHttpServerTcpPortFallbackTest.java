package com.xebyte.core;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.IOException;
import java.net.BindException;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.util.Map;

import static org.junit.Assert.*;

/**
 * The TCP port fallback must notice every listener that already serves the address,
 * not only one bound to the identical address. The JDK's {@code HttpServer} binds with
 * SO_REUSEADDR, and macOS then lets {@code 127.0.0.1:p} bind while another process
 * listens on {@code *:p}: no {@code BindException}, no fallback, and the other
 * process's loopback traffic silently arrives here instead.
 *
 * <p>Ports are always chosen by the OS, never the default 8089, which a real service
 * may be using on the machine running the tests.
 */
public class McpHttpServerTcpPortFallbackTest {

    private static final int RANGE = 16;

    private McpHttpServer server;

    @Before
    public void createServer() {
        server = new McpHttpServer("headless", Map::of);
    }

    @After
    public void stopServer() {
        server.stop();
    }

    @Test
    public void movesPastAPortHeldOnTheIpv4Wildcard() throws IOException {
        assertMovesPast("0.0.0.0");
    }

    @Test
    public void movesPastAPortHeldOnTheDualStackWildcard() throws IOException {
        assertMovesPast(null);
    }

    @Test
    public void movesPastAPortHeldOnTheSameAddress() throws IOException {
        assertMovesPast("127.0.0.1");
    }

    @Test
    public void exactPortFailsWhenItIsHeldOnTheWildcard() throws IOException {
        try (ServerSocket other = listen("0.0.0.0")) {
            IOException e = assertThrows(IOException.class, () -> start(other.getLocalPort(), 1));

            assertTrue(e.getMessage(), e.getMessage().startsWith("No free TCP port in "));
            assertTrue("cause: " + e.getCause(), e.getCause() instanceof BindException);
            assertFalse(server.isRunning());
            assertEquals(-1, server.tcpPort());
        }
    }

    /** The reverse overlap: our wildcard listener would never see loopback traffic. */
    @Test
    public void wildcardBindIsRefusedWhenLoopbackIsHeld() throws IOException {
        try (ServerSocket other = listen("127.0.0.1")) {
            assertThrows(BindException.class, () -> McpHttpServer.bindTcp(
                    new InetSocketAddress("0.0.0.0", other.getLocalPort())));
        }
    }

    /**
     * Windows refuses the wildcard probe when any single address holds the port, such as a
     * LAN address that does not overlap ours. Simulated, so it runs on every system.
     */
    @Test
    public void onWindowsARefusedProbeAloneDoesNotMakeThePortTaken() throws IOException {
        int free;
        try (ServerSocket socket = listen("127.0.0.1")) {
            free = socket.getLocalPort();
        }
        McpHttpServer.requireNoOverlappingListener(
                new InetSocketAddress("127.0.0.1", free), "Windows 11", REFUSED);
    }

    @Test
    public void onWindowsARefusedProbeCountsWhenOurAddressIsServed() throws IOException {
        for (String held : new String[] {"0.0.0.0", "127.0.0.1"}) {
            try (ServerSocket other = listen(held)) {
                assertThrows(held, BindException.class, () -> McpHttpServer.requireNoOverlappingListener(
                        new InetSocketAddress("127.0.0.1", other.getLocalPort()), "Windows 11", REFUSED));
            }
        }
    }

    /**
     * Node, among others, listens on {@code [::]} for IPv4 as well. Windows then allows a
     * bind to {@code 0.0.0.0} and refuses only one to {@code [::]}. The JDK cannot open such
     * a listener there, so the probe's answers are simulated.
     */
    @Test
    public void onWindowsADualStackListenerCountsWhenOurAddressIsServed() throws IOException {
        for (String ours : new String[] {"127.0.0.1", "0.0.0.0"}) {
            try (ServerSocket other = listen("127.0.0.1")) {
                assertThrows(ours, BindException.class, () -> McpHttpServer.requireNoOverlappingListener(
                        new InetSocketAddress(ours, other.getLocalPort()), "Windows 11", ONLY_IPV6_REFUSED));
            }
        }
    }

    /** A listener on {@code [::1]}, or on {@code [::]} for IPv6 only, leaves IPv4 to us. */
    @Test
    public void onWindowsAnIpv6OnlyListenerDoesNotMakeThePortTaken() throws IOException {
        int free;
        try (ServerSocket socket = listen("127.0.0.1")) {
            free = socket.getLocalPort();
        }
        for (String ours : new String[] {"127.0.0.1", "0.0.0.0"}) {
            McpHttpServer.requireNoOverlappingListener(
                    new InetSocketAddress(ours, free), "Windows 11", ONLY_IPV6_REFUSED);
        }
    }

    /** Our own wildcard bind really is refused there, whichever address holds the port. */
    @Test
    public void onWindowsARefusedProbeBlocksAWildcardBind() {
        assertThrows(BindException.class, () -> McpHttpServer.requireNoOverlappingListener(
                new InetSocketAddress("0.0.0.0", 8089), "Windows 11", REFUSED));
    }

    /** macOS refuses the probe only for a real overlap, so nothing needs to be asked. */
    @Test
    public void onMacOsARefusedProbeIsEnough() {
        assertThrows(BindException.class, () -> McpHttpServer.requireNoOverlappingListener(
                new InetSocketAddress("127.0.0.1", 8089), "Mac OS X", REFUSED));
    }

    private static final McpHttpServer.BindProbe REFUSED = (host, port) -> {
        throw new BindException("Address already in use: bind");
    };

    private static final McpHttpServer.BindProbe ONLY_IPV6_REFUSED = (host, port) -> {
        if (host.contains(":")) {
            throw new BindException("Address already in use: bind");
        }
    };

    /** Connections the server closed linger in TIME_WAIT; they must not count as holding the port. */
    @Test
    public void restartsOnTheSamePortAfterServingRequests() throws IOException {
        start(0, 1);
        int port = server.tcpPort();
        for (int i = 0; i < 3; i++) {
            assertServes(port);
            server.stop();
            start(port, 1);
            assertEquals(port, server.tcpPort());
        }
        assertServes(port);
    }

    @Test
    public void portZeroBindsAPortTheOsPicked() throws IOException {
        start(0, RANGE);

        assertTrue(server.tcpPort() > 0);
        assertServes(server.tcpPort());
    }

    private void assertMovesPast(String heldAddress) throws IOException {
        try (ServerSocket other = listen(heldAddress)) {
            int held = other.getLocalPort();

            start(held, RANGE);

            int bound = server.tcpPort();
            assertTrue("held " + held + ", bound " + bound, bound > held && bound < held + RANGE);
            assertServes(bound);
            // The other process still receives its own loopback traffic.
            other.setSoTimeout(5000);
            try (Socket client = new Socket(InetAddress.getByName("127.0.0.1"), held)) {
                assertAccepts(other, client);
            }
        }
    }

    /**
     * {@code other} accepts {@code client}. On Windows the port check connects to the held
     * port too, so its connections may be queued first.
     */
    private static void assertAccepts(ServerSocket other, Socket client) throws IOException {
        while (true) {
            // Times out, failing the test, when the client went to another listener.
            try (Socket accepted = other.accept()) {
                if (accepted.getPort() == client.getLocalPort()) {
                    return;
                }
            }
        }
    }

    private void start(int port, int range) throws IOException {
        server.start(new McpHttpServer.Config(false, true, "127.0.0.1", port, range, 2));
    }

    /** Listen on an OS-chosen port with room for the fallback range above it; null = every address. */
    private static ServerSocket listen(String address) throws IOException {
        while (true) {
            ServerSocket socket = new ServerSocket();
            socket.bind(address == null ? new InetSocketAddress(0) : new InetSocketAddress(address, 0));
            if (socket.getLocalPort() + RANGE <= 65535) {
                return socket;
            }
            socket.close();
        }
    }

    private static void assertServes(int port) throws IOException {
        HttpURLConnection c = (HttpURLConnection)
                URI.create("http://127.0.0.1:" + port + "/check_connection").toURL().openConnection();
        c.setConnectTimeout(5000);
        c.setReadTimeout(5000);
        c.setRequestProperty("Connection", "close");
        assertEquals(200, c.getResponseCode());
        try (var body = c.getInputStream()) {
            assertTrue(new String(body.readAllBytes()).contains("\"server_kind\""));
        }
    }
}
