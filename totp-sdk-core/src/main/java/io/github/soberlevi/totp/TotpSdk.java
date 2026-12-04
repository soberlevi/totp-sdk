package io.github.soberlevi.totp;

/**
 * TOTP SDK 入口：只做生成和验证。
 *
 * 参数固定为身份验证器 App 的通用约定：HMAC-SHA1、6 位、30 秒，
 * 验证允许 ±1 个周期的时钟偏差。密钥的存储、用户绑定由接入方负责。
 */
public interface TotpSdk {

    /** 创建默认配置的 SDK 实例。 */
    static TotpSdk create() {
        return new DefaultTotpSdk();
    }

    /**
     * 简单生成：传账号信息，一次返回密钥、二维码内容和二维码图片。
     *
     * @param accountInfo 账号信息，扫码后显示在身份验证器里；不能含冒号
     */
    Enrollment generate(String accountInfo);

    /** 复杂生成第一步：只生成密钥（Base32 字符串）。 */
    String generateSecret();

    /**
     * 复杂生成第二步：用账号信息和密钥拼二维码内容（otpauth:// URI）。
     *
     * @param accountInfo 账号信息，不能含冒号
     * @param secret      {@link #generateSecret()} 生成的密钥
     */
    String buildOtpAuthUri(String accountInfo, String secret);

    /** 复杂生成第三步：把二维码内容渲染成 PNG 图片字节。 */
    byte[] generateQrPng(String otpAuthUri);

    /** 账号信息 + 密钥一步生成二维码图片，内部合并拼 URI 和渲染两步。 */
    byte[] generateQrPng(String accountInfo, String secret);

    /**
     * 使用密钥验证验证码。
     *
     * @param secret 绑定时保存的密钥
     * @param code   用户输入的 6 位验证码
     * @return 是否通过（允许 ±1 个周期偏差）
     */
    boolean verify(String secret, String code);
}
