import com.google.gson.*;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import javax.crypto.Cipher;
import javax.crypto.spec.*;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.hpke.HPKE;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECPublicKeySpec;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.Arrays.copyOfRange;

/** Independent consumer of the public wire fixtures. Never reads a device or network. */
public final class WireCheck {
    private final JsonObject v;
    private final PublicKey sender;
    private static final Provider BC = new BouncyCastleProvider();
    private static final HexFormat HEX = HexFormat.of();

    WireCheck(Path path) throws Exception {
        v = JsonParser.parseString(Files.readString(path)).getAsJsonObject();
        var curve = ECNamedCurveTable.getParameterSpec("secp256r1");
        var point = curve.getCurve().decodePoint(bytes("sender"));
        sender = KeyFactory.getInstance("EC", BC).generatePublic(new ECPublicKeySpec(point, curve));
    }

    private byte[] bytes(String field) { return HEX.parseHex(v.get(field).getAsString()); }
    private static byte[] join(byte[]... parts) {
        var out = new ByteArrayOutputStream();
        for (var part : parts) out.writeBytes(part);
        return out.toByteArray();
    }
    private static void require(boolean ok) {
        if (!ok) throw new IllegalArgumentException("wire mismatch");
    }
    private static byte[] hash(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }
    private void verify(byte[] message, byte[] signature) throws Exception {
        require(signature.length == 64);
        var verifier = Signature.getInstance("SHA256withPLAIN-ECDSA", BC);
        verifier.initVerify(sender);
        verifier.update(message);
        require(verifier.verify(signature));
    }

    private byte[] derive(byte[] info, int length) {
        var hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(bytes("secret"), bytes("enrollment"), info));
        byte[] result = new byte[length];
        hkdf.generateBytes(result, 0, length);
        return result;
    }

    private void enroll() throws Exception {
        var qr = join(new byte[]{1}, bytes("enrollment"), bytes("secret"), bytes("sender"));
        require(Base64.getUrlEncoder().withoutPadding().encodeToString(qr).equals(v.get("invitation").getAsString()));
        var body = bytes("body");
        var signed = String.join("\n", "squirrelops-relay-req/1", "relay.example", "POST",
            "/v1/enrollments", "1800000000", HEX.formatHex(bytes("route")), HEX.formatHex(hash(body)));
        require(Arrays.equals(bytes("signed"), signed.getBytes(UTF_8)));
        verify(bytes("signed"), bytes("request_signature"));
        var request = JsonParser.parseString(new String(body, UTF_8)).getAsJsonObject();
        require(request.get("id").getAsString().equals(HEX.formatHex(bytes("enrollment"))));
        var blob = bytes("blob");
        var cipher = Cipher.getInstance("ChaCha20-Poly1305");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(
            derive("squirrelops-enroll-blob/1".getBytes(UTF_8), 32), "ChaCha20"), new IvParameterSpec(blob, 0, 12));
        cipher.updateAAD(join(bytes("enrollment"), bytes("sender")));
        var plain = cipher.doFinal(blob, 12, blob.length - 12);
        require(Arrays.equals(plain, bytes("plain")));
        var phone = JsonParser.parseString(new String(plain, UTF_8)).getAsJsonObject();
        for (var field : List.of("v", "platform", "transport")) require(phone.get(field).equals(request.get(field)));
        require(phone.get("device_key").getAsString().equals(HEX.formatHex(bytes("public"))));
        var info = join("squirrelops-enroll-sas/1".getBytes(UTF_8), hash(blob), bytes("route"));
        long n = Integer.toUnsignedLong(ByteBuffer.wrap(derive(info, 4)).getInt());
        require(String.format(Locale.ROOT, "%06d", n % 1000000).equals(v.get("comparison").getAsString()));
    }

    private void receive(byte[] frame, long now) throws Exception {
        require(frame.length == 1280);
        var input = ByteBuffer.wrap(frame);
        require(input.get() == 1 && input.getLong() == 2);
        var route = copyOfRange(frame, 9, 25);
        require(Arrays.equals(route, bytes("route")) && Byte.toUnsignedInt(frame[25]) <= 1);
        require(Integer.toUnsignedLong(input.getInt(42)) > now);
        var sealed = copyOfRange(frame, 46, 1118);
        verify(join("squirrelops-push-msg/1".getBytes(UTF_8), route, sealed), copyOfRange(frame, 1118, 1182));
        var hpke = new HPKE(HPKE.mode_base, HPKE.kem_X25519_SHA256,
                            HPKE.kdf_HKDF_SHA256, HPKE.aead_CHACHA20_POLY1305);
        var keys = hpke.deserializePrivateKey(bytes("device"), bytes("public"));
        var context = hpke.setupBaseR(Arrays.copyOf(sealed, 32), keys,
                                      join("squirrelops-push/1".getBytes(UTF_8), route));
        var padded = context.open(new byte[0], copyOfRange(sealed, 32, sealed.length));
        require(padded.length == 1024 && Arrays.equals(padded, bytes("padded")));
        int length = Short.toUnsignedInt(ByteBuffer.wrap(padded).getShort());
        require(length <= 1022);
        for (int i = 2 + length; i < padded.length; i++) require(padded[i] == 0);
        var alert = JsonParser.parseString(new String(padded, 2, length, UTF_8));
        require(alert.equals(v.get("alert")));
    }

    private void reject(byte[] frame, long now) throws Exception {
        try { receive(frame, now); }
        catch (IllegalArgumentException | SignatureException expected) { return; }
        throw new AssertionError("invalid frame accepted");
    }

    public static void main(String[] args) throws Exception {
        var check = new WireCheck(Path.of(args[0]));
        check.enroll();
        var good = check.bytes("frame");
        check.receive(good, 1800000000);
        for (int offset : new int[]{0, 8, 9, 25, 46, 1100, 1118}) {
            var changed = good.clone();
            changed[offset] ^= (byte)0x80;
            check.reject(changed, 1800000000);
        }
        check.reject(Arrays.copyOf(good, 1279), 1800000000);
        check.reject(good, 1900000000);
        System.out.println("JVM enrollment, signed request, HPKE alert and nine rejection cases passed");
    }
}
