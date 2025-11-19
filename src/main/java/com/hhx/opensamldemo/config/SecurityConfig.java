package com.hhx.opensamldemo.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {
    @Bean
    public SecurityFilterChain commonFilterChain(HttpSecurity http) throws Exception {
        http
                // 配置请求授权规则
                .authorizeHttpRequests(auth -> auth
                        // 放行配置的路径（允许所有访问）
                        .anyRequest().permitAll()
                )
                // 关闭 CSRF（非生产环境可临时关闭，生产环境需根据场景配置）
                .csrf(AbstractHttpConfigurer::disable);

        return http.build();
    }
}
