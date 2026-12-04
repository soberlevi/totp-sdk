package io.github.soberlevi.totp;

/**
 * 简单生成 {@link TotpSdk#generate(String)} 的返回结果：绑定一次产出的全部东西。
 */
public final class Enrollment {

    private final String accountInfo;
    private final String secret;
    private final String otpAuthUri;
    private final byte[] qrPng;

    public Enrollment(String accountInfo, String secret, String otpAuthUri, byte[] qrPng) {
        this.accountInfo = accountInfo;
        this.secret = secret;
        this.otpAuthUri = otpAuthUri;
        this.qrPng = qrPng;
    }

    /** 账号信息，原样带回。 */
    public String accountInfo() {
        return accountInfo;
    }

    /** 新生成的密钥，接入方保存（建议加密存）。 */
    public String secret() {
        return secret;
    }

    /** 二维码的文本内容，前端可自己渲染。 */
    public String otpAuthUri() {
        return otpAuthUri;
    }

    /** 二维码 PNG 图片字节，直接给用户扫。 */
    public byte[] qrPng() {
        return qrPng;
    }
}
