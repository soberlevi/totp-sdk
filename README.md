# totp-sdk — TOTP 生成与验证 SDK

只做两件事：生成（密钥、二维码）和验证（验证码）。
参数固定为身份验证器 App 的通用约定：HMAC-SHA1、6 位、30 秒，验证允许 ±1 个周期偏差。
密钥的存储、用户绑定由接入方自己的系统负责。

## 模块

| 模块 | 说明 |
| --- | --- |
| `totp-sdk-core` | 纯 Java 核心，不依赖 Spring，普通 Java 项目可用 |
| `totp-sdk-spring-boot-starter` | Spring Boot 自动装配，引入后直接注入 `TotpSdk` |

核心算法使用现有库：java-otp（验证码生成/校验）、Apache Commons Codec（Base32）、
ZXing（二维码），SDK 只做薄封装。

## 全部方法

```java
public interface TotpSdk {
    // 简单生成：传账号信息，一次返回密钥 + 二维码内容 + 二维码图片
    Enrollment generate(String accountInfo);

    // 复杂生成（分步）
    String generateSecret();                                    // 生成密钥
    String buildOtpAuthUri(String accountInfo, String secret);  // 拼二维码内容
    byte[] generateQrPng(String otpAuthUri);                    // 二维码内容 -> 图片
    byte[] generateQrPng(String accountInfo, String secret);    // 账号信息 + 密钥 -> 图片

    // 验证
    boolean verify(String secret, String code);
}
```

## 使用

普通 Java：

```java
TotpSdk totpSdk = TotpSdk.create();

// 简单生成：绑定时调用一次
Enrollment enrollment = totpSdk.generate("张三");
String secret = enrollment.secret();   // 存进自己的数据库（建议加密存）
byte[] qrPng = enrollment.qrPng();     // 二维码图片，给用户扫

// 复杂生成：分步自己拼
String secret2 = totpSdk.generateSecret();
byte[] qrPng2 = totpSdk.generateQrPng("张三", secret2);

// 验证：登录时用保存的密钥校验用户输入的验证码
boolean ok = totpSdk.verify(secret, code);
```

Spring Boot：引入 starter 后直接注入，不用任何配置：

```java
@Service
public class LoginService {
    private final TotpSdk totpSdk;

    public LoginService(TotpSdk totpSdk) {
        this.totpSdk = totpSdk;
    }
}
```

账号信息不能包含冒号（身份验证器会按冒号把显示名切开），含冒号会抛
`IllegalArgumentException`。

## 构建

需要 JDK 8+、Maven 3.6.3+（Spring Boot 2.7.18）：

    mvn test
    mvn install
