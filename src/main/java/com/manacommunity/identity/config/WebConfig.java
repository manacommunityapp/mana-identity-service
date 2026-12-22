package com.manacommunity.identity.config;

import com.manacommunity.identity.kyc.storage.DefaultFileStorageService;
import com.manacommunity.identity.kyc.storage.FileStorageService;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class WebConfig implements WebMvcConfigurer {
    @Bean
    @ConditionalOnMissingBean(FileStorageService.class)
    public FileStorageService fileStorageService() {
        return new DefaultFileStorageService();
    }

    @Override
    public void addCorsMappings(CorsRegistry registry) {
        registry.addMapping("/swagger-ui.html").allowedOrigins("*");
        registry.addMapping("/v3/api-docs/**").allowedOrigins("*");
    }

}
