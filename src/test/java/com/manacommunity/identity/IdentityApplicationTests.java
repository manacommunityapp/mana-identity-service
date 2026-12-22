package com.manacommunity.identity;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;

@SpringBootTest
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:identitybootdb;DB_CLOSE_DELAY=-1;MODE=PostgreSQL",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "app.security.jwt.secret=test-identity-secret-key-0123456789abcdef0123456789abcdef",
        "app.security.jwt.issuer=mana-community"
})
class IdentityApplicationTests {

    @Test
    void contextLoadsWithoutCommunityOrMailDependencies() {
    }
}
