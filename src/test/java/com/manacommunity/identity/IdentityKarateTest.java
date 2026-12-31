package com.manacommunity.identity;

import com.intuit.karate.junit5.Karate;
import com.manacommunity.common.model.Community;
import com.manacommunity.common.security.JwtTokenProvider;
import com.manacommunity.common.user.model.AppUser;
import jakarta.persistence.EntityManager;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDate;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:identitykaratedb;DB_CLOSE_DELAY=-1;MODE=PostgreSQL",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "app.security.jwt.secret=test-identity-secret-key-0123456789abcdef0123456789abcdef",
        "app.security.jwt.issuer=mana-community",
        "mana.kyc.id-pepper=test-kyc-pepper"
})
class IdentityKarateTest {

    @LocalServerPort
    private int port;

    @Autowired
    private JwtTokenProvider jwtTokenProvider;

    @Autowired
    private EntityManager em;

    @Autowired
    private TransactionTemplate tx;

    @Karate.Test
    Karate identityApi() {
        long ts = System.nanoTime() % 1_000_000_000L;
        AppUser[] usersOut = new AppUser[2];
        tx.executeWithoutResult(status -> {
            Community own = Community.builder().type("APARTMENT").active(true).name("Identity Society " + ts).build();
            em.persist(own);
            AppUser resident = AppUser.builder()
                    .email("res_" + ts + "@identity.test").fullName("Identity Resident").role("MEMBER")
                    .phone("923" + (ts % 10000000L)).passwordHash("x").dateOfBirth(LocalDate.of(1992, 1, 1))
                    .gender("OTHER").isActive(true).community(own).build();
            AppUser admin = AppUser.builder()
                    .email("adm_" + ts + "@identity.test").fullName("Identity Admin").role("ADMIN")
                    .phone("823" + (ts % 10000000L)).passwordHash("x").dateOfBirth(LocalDate.of(1990, 1, 1))
                    .gender("OTHER").isActive(true).community(own).build();
            em.persist(resident);
            em.persist(admin);
            em.flush();
            usersOut[0] = resident;
            usersOut[1] = admin;
        });

        System.setProperty("karate.baseUrl", "http://localhost:" + port);
        System.setProperty("karate.residentToken", jwtTokenProvider.generateToken(usersOut[0]));
        System.setProperty("karate.adminToken", jwtTokenProvider.generateToken(usersOut[1]));
        return Karate.run("classpath:karate/identity.feature");
    }
}
