# SPDX-License-Identifier: MIT
# QA-11X Karate Labs BDD Contract Suite for @sinfallas/mcp-proxmox-rest Streamable HTTP

Feature: Streamable HTTP Security, Health, Metrics and MCP Contracts

  Background:
    * url karate.properties['baseUrl'] || 'http://127.0.0.1:8787'
    * def bearerToken = karate.properties['bearerToken'] || 'FAKE_TEST_ONLY_KARATE_TOKEN_0123456789ABCDEF'

  Scenario: Public healthcheck and OAuth resource metadata include OSHP headers
    Given path '/healthz'
    When method get
    Then status 200
    And match response.status == 'ok'
    And match response.service == '@sinfallas/mcp-proxmox-rest'
    And match header X-Content-Type-Options == 'nosniff'
    And match header X-Frame-Options == 'DENY'

    Given path '/.well-known/oauth-protected-resource'
    When method get
    Then status 200
    And match response.scopes_supported contains 'proxmox:read'

  Scenario: Protected /metrics and /mcp reject unauthenticated requests with 401
    Given path '/metrics'
    When method get
    Then status 401
    And match response.error == 'UNAUTHORIZED'

    Given path '/mcp'
    And header Content-Type = 'application/json'
    And request { jsonrpc: '2.0', id: 1, method: 'tools/list' }
    When method post
    Then status 401

  Scenario: Authenticated /metrics returns Prometheus RED counters and /mcp enforces JSON Content-Type
    Given path '/metrics'
    And header Authorization = 'Bearer ' + bearerToken
    When method get
    Then status 200
    And match response contains 'mcp_proxmox_http_requests_total'

    Given path '/mcp'
    And header Authorization = 'Bearer ' + bearerToken
    And header Content-Type = 'text/plain'
    And request 'not-json'
    When method post
    Then status 415
    And match response.error == 'UNSUPPORTED_MEDIA_TYPE'

  Scenario: Unsupported methods and unknown paths fail closed
    Given path '/mcp'
    When method get
    Then status 405

    Given path '/nonexistent-route'
    When method get
    Then status 404
