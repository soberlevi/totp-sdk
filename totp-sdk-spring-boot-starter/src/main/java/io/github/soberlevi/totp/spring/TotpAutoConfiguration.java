package io.github.soberlevi.totp.spring;

import io.github.soberlevi.totp.DefaultTotpSdk;
import io.github.soberlevi.totp.TotpSdk;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * 引入 starter 后自动装配 {@link TotpSdk} Bean，接入方直接注入使用。
 * 接入方自己定义了 TotpSdk Bean 时以接入方的为准。
 */
@AutoConfiguration
public class TotpAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public TotpSdk totpSdk() {
        return new DefaultTotpSdk();
    }
}
