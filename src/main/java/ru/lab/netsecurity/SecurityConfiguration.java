package ru.lab.netsecurity;

import java.util.HashSet;
import java.util.List;
import java.util.Map;

import jakarta.servlet.DispatcherType;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.authority.mapping.GrantedAuthoritiesMapper;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.user.OidcUserAuthority;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandlerImpl;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;

@Configuration(proxyBeanMethods = false)
class SecurityConfiguration {
    @Bean
    ClientRegistrationRepository clientRegistrations(
            @Value("${lab.public-origin}") String publicOrigin,
            @Value("${lab.keycloak-internal-url}") String internalUrl,
            @Value("${lab.oauth-client-secret}") String clientSecret) {
        String realmPath = "/idp/realms/vpn-lab";
        String issuer = publicOrigin + realmPath;
        String backchannel = internalUrl + realmPath + "/protocol/openid-connect";
        String frontchannel = issuer + "/protocol/openid-connect";

        ClientRegistration keycloak = ClientRegistration.withRegistrationId("keycloak")
                .clientId("vpn-web")
                .clientName("Keycloak")
                .clientSecret(clientSecret)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri(publicOrigin + "/login/oauth2/code/keycloak")
                .scope("openid", "profile")
                .issuerUri(issuer)
                .authorizationUri(frontchannel + "/auth")
                .tokenUri(backchannel + "/token")
                .jwkSetUri(backchannel + "/certs")
                .providerConfigurationMetadata(Map.of("end_session_endpoint", frontchannel + "/logout"))
                .build();

        return new InMemoryClientRegistrationRepository(keycloak);
    }

    @Bean
    SecurityFilterChain webSecurity(HttpSecurity http, ClientRegistrationRepository registrations,
                                    GrantedAuthoritiesMapper authoritiesMapper,
                                    @Value("${lab.public-origin}") String publicOrigin) throws Exception {
        var authorizationRequests = new DefaultOAuth2AuthorizationRequestResolver(
                registrations, "/oauth2/authorization");
        authorizationRequests.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());

        var logout = new OidcClientInitiatedLogoutSuccessHandler(registrations);
        logout.setPostLogoutRedirectUri(publicOrigin + "/");

        var accessDenied = new AccessDeniedHandlerImpl();
        accessDenied.setErrorPage("/forbidden");
        var login = new LoginUrlAuthenticationEntryPoint("/oauth2/authorization/keycloak");
        login.setFavorRelativeUris(true);

        return http
                .authorizeHttpRequests(requests -> requests
                        .dispatcherTypeMatchers(DispatcherType.ERROR, DispatcherType.FORWARD).permitAll()
                        .requestMatchers("/", "/styles.css").permitAll()
                        .requestMatchers("/network", "/profile").hasRole("LAB_READER")
                        .anyRequest().denyAll())
                .exceptionHandling(errors -> errors
                        .authenticationEntryPoint(login)
                        .accessDeniedHandler(accessDenied))
                .oauth2Login(oauth -> oauth
                        .authorizationEndpoint(endpoint -> endpoint.authorizationRequestResolver(authorizationRequests))
                        .userInfoEndpoint(endpoint -> endpoint.userAuthoritiesMapper(authoritiesMapper))
                        .failureUrl("/?login=failed"))
                .logout(config -> config.logoutSuccessHandler(logout))
                .build();
    }

    @Bean
    GrantedAuthoritiesMapper roleMapper() {
        return authorities -> {
            var mapped = new HashSet<GrantedAuthority>(authorities);
            for (var authority : authorities) {
                if (authority instanceof OidcUserAuthority oidc
                        && oidc.getIdToken().getClaims().get("lab_roles") instanceof List<?> roles
                        && roles.contains("reader")) {
                    mapped.add(new SimpleGrantedAuthority("ROLE_LAB_READER"));
                }
            }
            return mapped;
        };
    }
}
