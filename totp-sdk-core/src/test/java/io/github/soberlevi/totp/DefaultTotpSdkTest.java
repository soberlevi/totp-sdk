package io.github.soberlevi.totp;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 用 RFC 6238 官方测试向量验证：密钥 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
 * （ASCII "12345678901234567890" 的 Base32）在 T=59s 时 6 位码为 287082。
 */
class DefaultTotpSdkTest {

    private static final String RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    private final TotpSdk sdk = TotpSdk.create();

    @Test
    void generateReturnsSecretUriAndQr() {
        Enrollment enrollment = sdk.generate("张三");
        assertEquals("张三", enrollment.accountInfo());
        assertEquals(32, enrollment.secret().length());
        assertTrue(enrollment.otpAuthUri().startsWith("otpauth://totp/"));
        assertTrue(enrollment.otpAuthUri().contains("secret=" + enrollment.secret()));
        assertFalse(enrollment.otpAuthUri().contains("issuer"));
        assertPng(enrollment.qrPng());
    }

    @Test
    void complexGenerationSteps() {
        String secret = sdk.generateSecret();
        String uri = sdk.buildOtpAuthUri("user@example.com", secret);
        assertTrue(uri.startsWith("otpauth://totp/user%40example.com"));
        assertTrue(uri.contains("algorithm=SHA1&digits=6&period=30"));
        assertPng(sdk.generateQrPng(uri));
        assertPng(sdk.generateQrPng("user@example.com", secret));
    }

    @Test
    void verifyMatchesRfc6238Vector() {
        TotpSdk fixed = new DefaultTotpSdk(
                Clock.fixed(Instant.ofEpochSecond(59), ZoneOffset.UTC));
        assertTrue(fixed.verify(RFC_SECRET, "287082"));
        assertFalse(fixed.verify(RFC_SECRET, "000000"));
        assertFalse(fixed.verify(RFC_SECRET, "12345"));
        assertFalse(fixed.verify(RFC_SECRET, null));
    }

    @Test
    void verifyToleratesOnePeriodDrift() {
        // T=59 的码在 T=89 校验：差一个周期，在 ±1 容错内
        TotpSdk fixed = new DefaultTotpSdk(
                Clock.fixed(Instant.ofEpochSecond(89), ZoneOffset.UTC));
        assertTrue(fixed.verify(RFC_SECRET, "287082"));
    }

    @Test
    void accountInfoWithColonIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> sdk.generate("公司:张三"));
        assertThrows(IllegalArgumentException.class,
                () -> sdk.buildOtpAuthUri("公司:张三", RFC_SECRET));
        assertThrows(IllegalArgumentException.class,
                () -> sdk.generateQrPng("公司:张三", RFC_SECRET));
    }

    private static void assertPng(byte[] png) {
        assertTrue(png.length > 0);
        assertEquals((byte) 0x89, png[0]);
        assertEquals((byte) 'P', png[1]);
        assertEquals((byte) 'N', png[2]);
        assertEquals((byte) 'G', png[3]);
    }
}
