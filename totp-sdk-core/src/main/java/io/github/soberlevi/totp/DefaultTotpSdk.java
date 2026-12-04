package io.github.soberlevi.totp;

import com.eatthepath.otp.TimeBasedOneTimePasswordGenerator;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.WriterException;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import org.apache.commons.codec.binary.Base32;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * {@link TotpSdk} 的默认实现。
 *
 * 核心算法用 java-otp（只做验证码生成/校验），密钥生成用 JDK KeyGenerator，
 * Base32 用 Apache Commons Codec，二维码用 ZXing；本类只写薄封装：
 * otpauth URI 拼接和 ±1 周期验证窗口。
 */
public final class DefaultTotpSdk implements TotpSdk {

    private static final int DIGITS = 6;
    private static final int PERIOD_SECONDS = 30;
    private static final int ALLOWED_DISCREPANCY = 1;
    private static final int SECRET_BYTES = 20;
    private static final int QR_SIZE = 256;

    private final TimeBasedOneTimePasswordGenerator generator;
    private final Clock clock;

    public DefaultTotpSdk() {
        this(Clock.systemUTC());
    }

    DefaultTotpSdk(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock");
        try {
            this.generator = new TimeBasedOneTimePasswordGenerator(
                    Duration.ofSeconds(PERIOD_SECONDS),
                    DIGITS,
                    TimeBasedOneTimePasswordGenerator.TOTP_ALGORITHM_HMAC_SHA1);
        } catch (NoSuchAlgorithmException e) {
            // HmacSHA1 在每个 JVM 上都保证存在
            throw new IllegalStateException("HmacSHA1 不可用", e);
        }
    }

    @Override
    public Enrollment generate(String accountInfo) {
        String secret = generateSecret();
        String otpAuthUri = buildOtpAuthUri(accountInfo, secret);
        return new Enrollment(accountInfo, secret, otpAuthUri, generateQrPng(otpAuthUri));
    }

    @Override
    public String generateSecret() {
        try {
            KeyGenerator keyGenerator = KeyGenerator.getInstance(
                    TimeBasedOneTimePasswordGenerator.TOTP_ALGORITHM_HMAC_SHA1);
            keyGenerator.init(SECRET_BYTES * 8);
            byte[] rawKey = keyGenerator.generateKey().getEncoded();
            // 去掉 Base32 填充符，是身份验证器 App 显示/接受的形式
            return new Base32().encodeToString(rawKey).replace("=", "");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("HmacSHA1 KeyGenerator 不可用", e);
        }
    }

    @Override
    public String buildOtpAuthUri(String accountInfo, String secret) {
        validateAccountInfo(accountInfo);
        validateSecret(secret);
        // label 只有账号信息，没有 issuer
        return "otpauth://totp/" + urlEncode(accountInfo)
                + "?secret=" + secret
                + "&algorithm=SHA1"
                + "&digits=" + DIGITS
                + "&period=" + PERIOD_SECONDS;
    }

    @Override
    public byte[] generateQrPng(String otpAuthUri) {
        if (otpAuthUri == null || otpAuthUri.trim().isEmpty()) {
            throw new IllegalArgumentException("二维码内容不能为空");
        }
        try {
            BitMatrix matrix = new QRCodeWriter().encode(
                    otpAuthUri, BarcodeFormat.QR_CODE, QR_SIZE, QR_SIZE);
            BufferedImage image = MatrixToImageWriter.toBufferedImage(matrix);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ImageIO.write(image, "PNG", out);
            return out.toByteArray();
        } catch (WriterException | IOException e) {
            throw new IllegalStateException("生成二维码失败", e);
        }
    }

    @Override
    public byte[] generateQrPng(String accountInfo, String secret) {
        return generateQrPng(buildOtpAuthUri(accountInfo, secret));
    }

    @Override
    public boolean verify(String secret, String code) {
        validateSecret(secret);
        if (code == null || !code.matches("[0-9]{" + DIGITS + "}")) {
            return false;
        }
        SecretKey key = secretKey(secret);
        Instant now = clock.instant();
        try {
            // java-otp 只校验单个时间点，±1 周期容错在这里循环
            for (int offset = -ALLOWED_DISCREPANCY; offset <= ALLOWED_DISCREPANCY; offset++) {
                Instant candidate = now.plusSeconds((long) offset * PERIOD_SECONDS);
                if (generator.validateOneTimePassword(key, candidate, code)) {
                    return true;
                }
            }
            return false;
        } catch (InvalidKeyException e) {
            throw new IllegalStateException("验证验证码失败", e);
        }
    }

    private SecretKey secretKey(String base32Secret) {
        byte[] rawKey = new Base32().decode(base32Secret);
        if (rawKey.length == 0) {
            throw new IllegalArgumentException("密钥不是有效的 Base32");
        }
        return new SecretKeySpec(rawKey, generator.getAlgorithm());
    }

    private static void validateAccountInfo(String accountInfo) {
        if (accountInfo == null || accountInfo.trim().isEmpty()) {
            throw new IllegalArgumentException("账号信息不能为空");
        }
        // 身份验证器会按冒号把 label 切成 issuer 和账号名，所以直接拒绝
        if (accountInfo.contains(":") || accountInfo.contains("：")) {
            throw new IllegalArgumentException("账号信息不能包含冒号");
        }
    }

    private static void validateSecret(String secret) {
        if (secret == null || secret.trim().isEmpty()) {
            throw new IllegalArgumentException("密钥不能为空");
        }
    }

    private static String urlEncode(String value) {
        try {
            // URLEncoder 是表单编码，空格变 '+'，URI 里要 %20
            return URLEncoder.encode(value, StandardCharsets.UTF_8.name()).replace("+", "%20");
        } catch (java.io.UnsupportedEncodingException e) {
            // UTF-8 在每个 JVM 上都保证存在
            throw new IllegalStateException("UTF-8 不可用", e);
        }
    }
}
