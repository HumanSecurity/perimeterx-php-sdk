<?php

use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use Perimeterx\PerimeterxFirstPartyClient;
use Perimeterx\PerimeterxLogger;

use PerimeterxTests\MockHttpClient;
use PerimeterxTests\MockTransportGuzzleHttpClient;
use PerimeterxTests\TestUtils;

class PerimeterxFirstPartyClientTest extends PHPUnit\Framework\TestCase {
    private function getTestPxConfig() {
        $pxConfig = [
            'app_id' => 'PX_APP_ID',
            'cookie_key' => 'PX_COOKIE_KEY',
            'auth_token' => 'PX_AUTH_TOKEN',
            'sensitive_headers' => [],
            'debug_mode' => false,
            'first_party_timeout' => 4,
            'first_party_connect_timeout' => 1
        ];
        $pxConfig['logger'] = new PerimeterxLogger($pxConfig);
        return $pxConfig;
    }

    public function testNonFirstPartyPath() {
        TestUtils::initializeRequest('GET', '/not/a/first_party/path');
        $firstPartyClient = new PerimeterxFirstPartyClient($this->getTestPxConfig(), new MockHttpClient([]));
        $this->assertNull($firstPartyClient->handleFirstParty());
    }

    /**
     * @dataProvider provideFirstPartyPaths
     */
    public function testFirstPartyPathsSendProperRequest($path, $pathToCollector, $domain) {
        TestUtils::initializeRequest('GET', $path);

        $actualUri = '';
        $actualHeaders = [];

        $mockHttpClientCallbacks = ['GET' => function($uri, $httpOptions) use (&$actualUri, &$actualHeaders) {
            $actualUri = $uri;
            $actualHeaders = $httpOptions['headers'];
            return new Response();
        }];
        $firstPartyClient = new PerimeterxFirstPartyClient($this->getTestPxConfig(), new MockHttpClient($mockHttpClientCallbacks));
        $firstPartyClient->handleFirstParty();

        $this->assertEquals("https://$domain$pathToCollector", $actualUri);
        $this->assertEquals($domain, $actualHeaders['Host']);
        $this->assertEquals('1', $actualHeaders['X-PX-First-Party']);
        $this->assertEquals($_SERVER['REMOTE_ADDR'], $actualHeaders['X-PX-Enforcer-True-IP']);
    }

    /**
     * @dataProvider provideFirstPartyPaths
     */
    public function testFirstPartyRequestsDisableRedirectsAndSetTimeouts($path) {
        TestUtils::initializeRequest('GET', $path);

        $actualOptions = [];
        $mockHttpClientCallbacks = ['GET' => function($uri, $httpOptions) use (&$actualOptions) {
            $actualOptions = $httpOptions;
            return new Response();
        }];
        $firstPartyClient = new PerimeterxFirstPartyClient($this->getTestPxConfig(), new MockHttpClient($mockHttpClientCallbacks));
        $firstPartyClient->handleFirstParty();

        $this->assertFalse($actualOptions['allow_redirects']);
        $this->assertEquals(4, $actualOptions['timeout']);
        $this->assertEquals(1, $actualOptions['connect_timeout']);
    }

    /**
     * @dataProvider provideHostOverridePaths
     */
    public function testHostOverridePathsAreNotProxied($path) {
        TestUtils::initializeRequest('GET', $path);

        $requestSent = false;
        $mockHttpClientCallbacks = ['GET' => function() use (&$requestSent) {
            $requestSent = true;
            return new Response(200, ['Content-Type' => 'text/html'], '<script>alert(1)</script>');
        }];
        $firstPartyClient = new PerimeterxFirstPartyClient($this->getTestPxConfig(), new MockHttpClient($mockHttpClientCallbacks));

        $this->assertNull($firstPartyClient->handleFirstParty());
        $this->assertFalse($requestSent);
    }

    public function provideHostOverridePaths() {
        return [
            ['/_APP_ID/xhrhttp://tester.example:8080/poc.html'],
            ['/_APP_ID/xhrhttps://tester.example/poc.html'],
            ['/_APP_ID/xhr//tester.example/x'],
            ['/_APP_ID/xhr//tester.example/x?a=b'],
            ['/_APP_ID/captchahttp://tester.example:8080/poc.html'],
            ['/_APP_ID/captcha//tester.example/x'],
            ['/prefix/_APP_ID/xhr/api/v2/collector'],
            ['/prefix/_APP_ID/captcha/PX_APP_ID/captcha.js'],
            ['/_APP_ID/xhr'],
            ['/_APP_ID/captcha'],
        ];
    }

    /**
     * @dataProvider provideHostOverridePaths
     */
    public function testHostOverridePathsNeverReachGuzzleTransport($path) {
        TestUtils::initializeRequest('GET', $path);
        $sentRequests = [];
        $firstPartyClient = new PerimeterxFirstPartyClient($this->getTestPxConfig(), $this->createMockTransportClient([new Response()], $sentRequests));

        $firstPartyClient->handleFirstParty();

        $this->assertCount(0, $sentRequests);
    }

    /**
     * @dataProvider provideFirstPartyPathsAndUrlLookingSubPaths
     */
    public function testGuzzleSendsUpstreamRequestToHumanHost($path, $domain) {
        TestUtils::initializeRequest('GET', $path);
        $sentRequests = [];
        $firstPartyClient = new PerimeterxFirstPartyClient($this->getTestPxConfig(), $this->createMockTransportClient([new Response()], $sentRequests));

        $firstPartyClient->handleFirstParty();

        $this->assertCount(1, $sentRequests);
        $sentUri = $sentRequests[0]['request']->getUri();
        $this->assertEquals('https', $sentUri->getScheme());
        $this->assertEquals($domain, $sentUri->getHost());
        $this->assertNull($sentUri->getPort());
    }

    public function provideFirstPartyPathsAndUrlLookingSubPaths() {
        $retval = $this->provideUrlLookingSubPaths();
        foreach ($this->provideFirstPartyPaths() as $pathAndDomain) {
            array_push($retval, [$pathAndDomain[0], $pathAndDomain[2]]);
        }
        return $retval;
    }

    /**
     * @dataProvider provideFirstPartyPaths
     */
    public function testGuzzleDoesNotFollowUpstreamRedirect($path) {
        TestUtils::initializeRequest('GET', $path);
        $sentRequests = [];
        $responses = [
            new Response(302, ['Location' => 'http://tester.example:8080/poc.html']),
            new Response(200, ['Content-Type' => 'text/html'], '<script>alert(1)</script>')
        ];
        $firstPartyClient = new PerimeterxFirstPartyClient($this->getTestPxConfig(), $this->createMockTransportClient($responses, $sentRequests));

        $response = $firstPartyClient->handleFirstParty();

        $this->assertCount(1, $sentRequests);
        $this->assertStringNotContainsString('alert(1)', $response);
    }

    private function createMockTransportClient($responses, &$sentRequests) {
        $handlerStack = HandlerStack::create(new MockHandler($responses));
        $handlerStack->push(Middleware::history($sentRequests));
        return new MockTransportGuzzleHttpClient($handlerStack);
    }

    /**
     * @dataProvider provideUrlLookingSubPaths
     */
    public function testUrlLookingSubPathsStayOnHumanHost($path, $domain) {
        TestUtils::initializeRequest('GET', $path);

        $actualUri = '';
        $mockHttpClientCallbacks = ['GET' => function($uri) use (&$actualUri) {
            $actualUri = $uri;
            return new Response();
        }];
        $firstPartyClient = new PerimeterxFirstPartyClient($this->getTestPxConfig(), new MockHttpClient($mockHttpClientCallbacks));
        $firstPartyClient->handleFirstParty();

        $this->assertEquals('https', parse_url($actualUri, PHP_URL_SCHEME));
        $this->assertEquals($domain, parse_url($actualUri, PHP_URL_HOST));
        $this->assertNull(parse_url($actualUri, PHP_URL_PORT));
    }

    public function provideUrlLookingSubPaths() {
        $xhrDomain = str_replace("{{app_id}}", "px_app_id", PerimeterxFirstPartyClient::XHR_DOMAIN);
        return [
            ['/_APP_ID/xhr/http://tester.example:8080/poc.html', $xhrDomain],
            ['/_APP_ID/xhr/@tester.example/x', $xhrDomain],
            ['/_APP_ID/xhr/\\\\tester.example/x', $xhrDomain],
            ['/_APP_ID/captcha/http://tester.example:8080/poc.html', PerimeterxFirstPartyClient::CAPTCHA_DOMAIN],
            ['/_APP_ID/captcha/@tester.example/x', PerimeterxFirstPartyClient::CAPTCHA_DOMAIN],
        ];
    }

    /**
     * @dataProvider provideFirstPartyPathsAndErrorResponseCodes
     */
    public function testFirstPartyPathsReturn200OnHttpStatusError($path, $responseStatus) {
        TestUtils::initializeRequest('GET', $path);
        $mockHttpClientCallbacks = ['GET' => function() use ($responseStatus) { return new Response($responseStatus, [], "Response body with error"); }];
        $firstPartyClient = new PerimeterxFirstPartyClient($this->getTestPxConfig(), new MockHttpClient($mockHttpClientCallbacks));
        $response = $firstPartyClient->handleFirstParty();
        $this->assertEquals(200, http_response_code());
        $this->assertEquals('', $response);
    }

    /**
     * @dataProvider provideFirstPartyPaths
     */
    public function testFirstPartyPathsReturn200OnException($firstPartyPath) {
        TestUtils::initializeRequest('GET', $firstPartyPath);
        $mockHttpClientCallbacks = ['GET' => function() { throw new Exception("Random Exception"); }];
        $firstPartyClient = new PerimeterxFirstPartyClient($this->getTestPxConfig(), new MockHttpClient($mockHttpClientCallbacks));
        $response = $firstPartyClient->handleFirstParty();
        $this->assertEquals(200, http_response_code());
        $this->assertEquals('', $response);
    }

    public function provideFirstPartyPathsAndErrorResponseCodes() {
        $retval = [];
        foreach ($this->provideFirstPartyPaths() as $pathAndDomain) {
            foreach ([400, 404, 500] as $status) {
                array_push($retval, [$pathAndDomain[0], $status]);
            }
        }

        return $retval;
    }

    public function provideFirstPartyPaths() {
        return [
            ['/_APP_ID/init.js', '/PX_APP_ID/main.min.js', PerimeterxFirstPartyClient::CLIENT_DOMAIN],
            ['/_APP_ID/captcha/PX_APP_ID/captcha.js', '/PX_APP_ID/captcha.js', PerimeterxFirstPartyClient::CAPTCHA_DOMAIN],
            ['/_APP_ID/xhr/api/v2/collector', '/api/v2/collector', str_replace("{{app_id}}", "px_app_id", PerimeterxFirstPartyClient::XHR_DOMAIN)]
        ];
    }

    public function testNonCodeDefenderFirstPartyPath() {
        TestUtils::initializeRequest('GET', '/not/a/first_party/path');
        $firstPartyClient = new PerimeterxFirstPartyClient($this->getTestPxConfig(), new MockHttpClient([]));
        $this->assertNull($firstPartyClient->handleCodeDefenderFirstParty());
    }

    public function testCodeDefenderReportsPath() {
        $thirdPartyUri = '/api/v1/PX_APP_ID/d/p';
        TestUtils::initializeRequest('GET', "/_APP_ID/reports$thirdPartyUri");

        $actualUri = '';
        $actualHeaders = [];

        $mockHttpClientCallbacks = ['GET' => function($uri, $httpOptions) use (&$actualUri, &$actualHeaders) {
            $actualUri = $uri;
            $actualHeaders = $httpOptions['headers'];
            return new Response();
        }];
        $firstPartyClient = new PerimeterxFirstPartyClient($this->getTestPxConfig(), new MockHttpClient($mockHttpClientCallbacks));
        $firstPartyClient->handleCodeDefenderFirstParty();

        $this->assertEquals('https://' . PerimeterxFirstPartyClient::CD_DOMAIN . $thirdPartyUri, $actualUri);
        $this->assertEquals(PerimeterxFirstPartyClient::CD_DOMAIN, $actualHeaders['Host']);
        $this->assertEquals('1', $actualHeaders['X-PX-First-Party']);
        $this->assertEquals($_SERVER['REMOTE_ADDR'], $actualHeaders['X-PX-Enforcer-True-IP']);
    }
}