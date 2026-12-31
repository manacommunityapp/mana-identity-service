Feature: Identity microservice public key, communities, and KYC RBAC

  Background:
    * url baseUrl

  Scenario: Identity auth endpoints and KYC documents enforce role-based access
    * configure headers = null
    Given path '/api/kyc/pending'
    When method GET
    Then match [401, 403] contains responseStatus

    Given path '/api/kyc/documents'
    And header Authorization = 'Bearer ' + residentToken
    When method GET
    Then status 200

    Given path '/api/kyc/pending'
    And header Authorization = 'Bearer ' + residentToken
    When method GET
    Then status 403

    Given path '/api/kyc/pending'
    And header Authorization = 'Bearer ' + adminToken
    When method GET
    Then status 200

    Given path '/api/v1/auth/public-key'
    And header Authorization = 'Bearer ' + residentToken
    When method GET
    Then status 200
