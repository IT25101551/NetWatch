package netwatch;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.*;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {
    @Bean
    UserDetailsService users(@Value("${spring.security.user.password}") String adminPassword,
                             @Value("${netwatch.viewer.password}") String userPassword) {
        return new InMemoryUserDetailsManager(
                User.withUsername("admin").password("{noop}" + adminPassword).roles("ADMIN").build(),
                User.withUsername("user").password("{noop}" + userPassword).roles("USER").build());
    }

    @Bean
    SecurityFilterChain security(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(a -> a
                        .requestMatchers("/login.html", "/login.css", "/csrf").permitAll()
                        .requestMatchers("/user.html", "/theme.css", "/style.css", "/hero.js", "/api/status").authenticated()
                        .anyRequest().hasRole("ADMIN"))
                .formLogin(f -> f.loginPage("/login.html").loginProcessingUrl("/login")
                        .successHandler((req, res, auth) -> res.sendRedirect(
                                auth.getAuthorities().stream().anyMatch(r -> r.getAuthority().equals("ROLE_ADMIN"))
                                        ? "/" : "/user.html"))
                        .permitAll())
                .exceptionHandling(e -> e.accessDeniedHandler((req, res, ex) -> {
                    if (req.getRequestURI().equals("/")) res.sendRedirect("/user.html");
                    else res.sendError(403);
                }))
                .logout(l -> l.logoutSuccessUrl("/login.html?logout").permitAll());
        return http.build();
    }
}