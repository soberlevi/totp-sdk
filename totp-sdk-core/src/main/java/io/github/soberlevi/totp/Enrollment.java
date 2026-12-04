package io.github.soberlevi.totp;

/**
 * 简单生成 {@link TotpSdk#generate(String)} 的返回结果：绑定一次产出的全部东西。
 *
 * @param accountInfo 账号信息，原样带回
 * @param secret      新生成的密钥，接入方保存（建议加密存）
 * @param otpAuthUri  二维码的文本内容，前端可自己渲染
 * @param qrPng       二维码 PNG 图片字节，直接给用户扫
 */
public record Enrollment(
        String accountInfo,
        String secret,
        String otpAuthUri,
        byte[] qrPng) {
}
