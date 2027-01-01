package com.elarni.traffic;

import android.app.Activity;
import android.os.Bundle;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructTimeval;
import android.widget.TextView;
import org.json.JSONObject;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;

/** Each flavor has its own UID so the real Android connection-owner API is exercised. */
public final class TrafficActivity extends Activity {
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        TextView text = new TextView(this); text.setText("Synthetic Elarni traffic check"); setContentView(text);
        String token = getIntent().getStringExtra("token");
        String mode = getIntent().getStringExtra("mode");
        if ("vpn".equals(mode) || "consent".equals(mode)) {
            // Consent comes from appops; prepare() then makes this app the current VPN, also without a tunnel.
            if (android.net.VpnService.prepare(this) == null && "vpn".equals(mode)) startService(new android.content.Intent(this, TrafficVpnService.class).putExtras(getIntent()));
            finish();
            return;
        }
        String address = getIntent().getStringExtra("address");
        int port = getIntent().getIntExtra("port", 0);
        new Thread(() -> {
            JSONObject result = new JSONObject();
            try {
                result.put("token", token);
                if (!android.os.Build.MODEL.contains("sdk_gphone") || token == null || !token.matches("[a-z0-9]+") ||
                    !(host(address) || "198.18.0.81".equals(address) || "fdfe:dcba:9876::10".equals(address)) || port < 1024 || port > 65535) throw new IOException("Invalid fixture scope");
                InetAddress target = InetAddress.getByName(address);
                android.net.ConnectivityManager connectivity = getSystemService(android.net.ConnectivityManager.class);
                android.net.Network active = connectivity.getActiveNetwork();
                android.net.NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(active);
                result.put("network", active == null ? "none" : active.toString());
                result.put("vpn", capabilities != null && capabilities.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN));
                if ("flows".equals(mode)) {
                    result.put("flows", flows(target, port));
                } else if ("systemDns".equals(mode)) {
                    if (capabilities == null || !capabilities.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) throw new IOException("Resolver fixture requires active VPN");
                    StringBuilder answers = new StringBuilder();
                    for (InetAddress answer : InetAddress.getAllByName(token.substring(0,24) + ".elarni.test")) answers.append(answer.getHostAddress()).append("\n");
                    result.put("body", answers.toString());
                } else if ("tcp".equals(mode) || "httpProxy".equals(mode) || "socksProxy".equals(mode)) {
                    String proxyAddress = getIntent().getStringExtra("proxyAddress");
                    int proxyPort = getIntent().getIntExtra("proxyPort", 0);
                    boolean proxy = !"tcp".equals(mode);
                    if (proxy && (proxyAddress == null || NetworkInterface.getByInetAddress(InetAddress.getByName(proxyAddress)) == null || proxyPort < 1024 || proxyPort > 65535)) throw new IOException("Proxy fixture must be on this emulator");
                    // Off the VPN, Elarni is not on the path: a loaded host that answers late gets one more try,
                    // as a reload would. Through the VPN a stall is what the checks look for, so it fails at once.
                    boolean direct = capabilities == null || !capabilities.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN);
                    for (int attempt = 1; ; attempt++) {
                        try (Socket socket = new Socket()) {
                            // For a reply that comes back short: when the request began, by the clock the peers' logs use, and how far it got.
                            long began = android.os.SystemClock.elapsedRealtime(); result.put("at", java.time.Instant.now().toString());
                            socket.setSoTimeout(4000); socket.connect(new InetSocketAddress(proxy ? InetAddress.getByName(proxyAddress) : target, proxy ? proxyPort : port), 4000);
                            result.put("connectMs", android.os.SystemClock.elapsedRealtime() - began);
                            if ("socksProxy".equals(mode)) {
                                OutputStream output = socket.getOutputStream(); DataInputStream input = new DataInputStream(socket.getInputStream());
                                output.write(new byte[]{5,1,2});
                                if (input.readUnsignedByte()!=5 || input.readUnsignedByte()!=2) throw new IOException("SOCKS authentication not selected");
                                byte[] user="fixture-user".getBytes(StandardCharsets.US_ASCII), password="fixture-password".getBytes(StandardCharsets.US_ASCII);
                                output.write(1); output.write(user.length); output.write(user); output.write(password.length); output.write(password);
                                if (input.readUnsignedByte()!=1 || input.readUnsignedByte()!=0) throw new IOException("SOCKS login rejected");
                                output.write(new byte[]{5,1,0,1}); output.write(target.getAddress()); output.write(port>>8); output.write(port);
                                if (input.readUnsignedByte()!=5 || input.readUnsignedByte()!=0) throw new IOException("SOCKS connect rejected");
                                input.readByte(); int kind=input.readUnsignedByte(); int length=kind==1?4:kind==4?16:input.readUnsignedByte();
                                input.readFully(new byte[length+2]);
                            }
                            String requestTarget = "httpProxy".equals(mode) ? "http://"+address+":"+port+"/fixture" : "/fixture";
                            String login = "httpProxy".equals(mode) ? "Proxy-Authorization: Basic "+android.util.Base64.encodeToString("fixture-user:fixture-password".getBytes(StandardCharsets.US_ASCII), android.util.Base64.NO_WRAP)+"\r\n" : "";
                            socket.getOutputStream().write(("GET "+requestTarget+" HTTP/1.1\r\nHost: fixture.elarni.test\r\n"+login+"Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                            ByteArrayOutputStream bytes = new ByteArrayOutputStream(); byte[] buffer = new byte[1024];
                            int count; while ((count = socket.getInputStream().read(buffer)) > 0) {
                                if (bytes.size() == 0) result.put("firstByteMs", android.os.SystemClock.elapsedRealtime() - began);
                                bytes.write(buffer, 0, count); if (bytes.size() > 8192) throw new IOException("Response too large");
                            }
                            result.put("endMs", android.os.SystemClock.elapsedRealtime() - began); result.put("bytes", bytes.size());
                            result.put("body", bytes.toString("UTF-8"));
                            break;
                        } catch (SocketTimeoutException timeout) { if (!direct || attempt == 2) throw timeout; }
                    }
                } else {
                    byte[] payload = "elarni-udp-fixture".getBytes(StandardCharsets.US_ASCII);
                    if ("dns".equals(mode)) payload = new byte[]{0x12,0x34,1,0,0,1,0,0,0,0,0,0,7,'f','i','x','t','u','r','e',4,'t','e','s','t',0,0,1,0,1};
                    try (DatagramSocket socket = new DatagramSocket()) {
                        // Like a stub resolver, send again each second within the 4 s budget: one lost datagram
                        // on a loaded emulator must not fail the check.
                        byte[] bytes = new byte[8192]; DatagramPacket packet = new DatagramPacket(bytes, bytes.length);
                        socket.setSoTimeout(1000);
                        for (int attempt = 1; ; attempt++) {
                            socket.send(new DatagramPacket(payload, payload.length, target, port));
                            try { socket.receive(packet); break; }
                            catch (SocketTimeoutException timeout) { if (attempt == 4) throw timeout; }
                        }
                        if ("dns".equals(mode)) {
                            int offset = packet.getLength() - 4;
                            if (offset < 12 || bytes[0] != 0x12 || bytes[1] != 0x34) throw new IOException("Invalid DNS reply");
                            result.put("body", (bytes[offset]&255)+"."+(bytes[offset+1]&255)+"."+(bytes[offset+2]&255)+"."+(bytes[offset+3]&255));
                        } else result.put("body", new String(bytes, 0, packet.getLength(), StandardCharsets.US_ASCII));
                    }
                }
                result.put("success", true);
            } catch (Exception error) { try { result.put("success", false); result.put("error", error.toString()); } catch (Exception ignored) { } }
            try (FileOutputStream file = openFileOutput("result.json", MODE_PRIVATE)) { file.write(result.toString().getBytes(StandardCharsets.UTF_8)); file.getFD().sync(); }
            catch (Exception ignored) { }
            runOnUiThread(this::finish);
        }, "Synthetic traffic").start();
    }

    /** Opens the flows the extras describe, one after another, each from a socket of its own, and says what answered each. */
    private org.json.JSONArray flows(InetAddress target, int port) throws Exception {
        String kind = getIntent().getStringExtra("kind"), bind = getIntent().getStringExtra("bind"), via = getIntent().getStringExtra("via");
        int count = getIntent().getIntExtra("count", 1), index = getIntent().getIntExtra("index", 0), source = getIntent().getIntExtra("source", 0);
        boolean tcp = "tcp".equals(kind), dns = "dns".equals(kind);
        InetSocketAddress to = dns ? new InetSocketAddress(InetAddress.getByName("198.51.100.254"), 53) : new InetSocketAddress(target, port);
        byte[] payload = dns ? new byte[]{0x12,0x34,1,0,0,1,0,0,0,0,0,0,7,'f','i','x','t','u','r','e',4,'t','e','s','t',0,0,1,0,1}
            : (tcp ? "GET /fixture HTTP/1.1\r\nHost: fixture.elarni.test\r\nConnection: close\r\n\r\n" : "elarni-udp-fixture").getBytes(StandardCharsets.US_ASCII);
        org.json.JSONArray results = new org.json.JSONArray();
        for (int i = 0; i < count; i++) {
            FileDescriptor socket = Os.socket(OsConstants.AF_INET, tcp ? OsConstants.SOCK_STREAM : OsConstants.SOCK_DGRAM, 0);
            try {
                // SO_BINDTODEVICE (25) and IP_UNICAST_IF (50, the index in network order), as asm-generic/socket.h and linux/in.h number them.
                if ("device".equals(bind)) Os.class.getMethod("setsockoptIfreq", FileDescriptor.class, int.class, int.class, String.class).invoke(null, socket, OsConstants.SOL_SOCKET, 25, via);
                if ("hint".equals(bind)) Os.setsockoptInt(socket, OsConstants.IPPROTO_IP, 50, Integer.reverseBytes(index));
                if (source != 0) Os.bind(socket, InetAddress.getByName("0.0.0.0"), source);
                Os.setsockoptTimeval(socket, OsConstants.SOL_SOCKET, OsConstants.SO_RCVTIMEO, StructTimeval.fromMillis("none".equals(bind) ? 4000 : 1500));
                if (tcp) { Os.setsockoptTimeval(socket, OsConstants.SOL_SOCKET, OsConstants.SO_SNDTIMEO, StructTimeval.fromMillis(4000)); Os.connect(socket, to.getAddress(), to.getPort()); Os.write(socket, payload, 0, payload.length); }
                else Os.sendto(socket, payload, 0, payload.length, 0, to.getAddress(), to.getPort());
                StringBuilder reply = new StringBuilder(); byte[] bytes = new byte[2048];
                do {
                    int size = Os.read(socket, bytes, 0, bytes.length);
                    if (size <= 0) break;
                    reply.append(new String(bytes, 0, size, StandardCharsets.ISO_8859_1));
                } while (tcp);
                results.put(dns ? (reply.length() <= 12 ? "none" : (reply.charAt(3) & 15) == 0 ? "answer" : "refused") : reply.indexOf("proxy:") >= 0 ? "proxy" : reply.indexOf("direct:") >= 0 ? "direct" : "none");
            } catch (Exception error) { results.put(String.valueOf(error instanceof java.lang.reflect.InvocationTargetException ? error.getCause() : error)); }
            finally { Os.close(socket); }
        }
        return results;
    }

    /** The emulator's name for its host, or the host's private address, which scripts/check-android passes where the
     *  fixtures do not listen on the host's loopback. A literal only: no name is resolved before the scope is known. */
    private static boolean host(String address) throws UnknownHostException {
        return "10.0.2.2".equals(address) ||
            address != null && address.matches("\\d{1,3}(\\.\\d{1,3}){3}") && InetAddress.getByName(address).isSiteLocalAddress();
    }
}
