package ai.stogas;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.File;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.*;

class SignatureTest {
    // The HSS/LMS signature of a gateway is ours to make, so a check that shares no code with it must
    // accept it. Java has one of its own since version 21.
    @Test void javaChecksTheHashBasedSignatureOfAGateway() throws Exception {
        KeyFactory keys;
        try {
            keys = KeyFactory.getInstance("HSS/LMS");
        } catch (NoSuchAlgorithmException missing) {
            assumeTrue(false, "this Java has no HSS/LMS");
            return;
        }
        var sample = new ObjectMapper().readTree(new File("../../tests/fixtures/log-batch-v1.json"));
        var decoder = Base64.getDecoder();
        var key = keys.generatePublic(new X509EncodedKeySpec(decoder.decode(sample.at("/public_key/hss_lms").asText())));
        var signature = decoder.decode(sample.at("/batch/signature/hss_lms").asText());
        var message = HexFormat.of().parseHex(sample.at("/message").asText());
        assertEquals(5_848, signature.length);
        assertTrue(verifies(key, message, signature));
        message[message.length - 1] ^= 1;
        assertFalse(verifies(key, message, signature));
    }

    private static boolean verifies(PublicKey key, byte[] message, byte[] signature) throws Exception {
        var check = Signature.getInstance("HSS/LMS");
        check.initVerify(key);
        check.update(message);
        return check.verify(signature);
    }
}
