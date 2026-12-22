package com.manacommunity.identity;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Import;
import org.springframework.scheduling.annotation.EnableAsync;

@EnableAsync
@SpringBootApplication(scanBasePackages = {
        "com.manacommunity.identity",
        "com.manacommunity.common.security",
        "com.manacommunity.common.exception",
        "com.manacommunity.common.notification"
})
@Import(com.manacommunity.common.util.SecurityErrorWriter.class)
@EnableConfigurationProperties
public class ManaIdentityServiceApplication {

    public static void main(String[] args) {
        SpringApplication.run(ManaIdentityServiceApplication.class, args);
    }
}
