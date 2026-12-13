<?php

use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use Perimeterx\Utils\GuzzleHttpClient;

class GuzzleHttpClientTest extends PHPUnit\Framework\TestCase {
    public function testRequestForwardsRedirectAndTimeoutOptions() {
        $mockHandler = new MockHandler([new Response(200)]);
        $client = new GuzzleHttpClient('https://collector.example', HandlerStack::create($mockHandler));

        $client->request('GET', 'https://collector.example/api/v2/collector', [
            'allow_redirects' => false,
            'timeout' => 4,
            'connect_timeout' => 1
        ]);

        $options = $mockHandler->getLastOptions();
        $this->assertFalse($options['allow_redirects']);
        $this->assertEquals(4, $options['timeout']);
        $this->assertEquals(1, $options['connect_timeout']);
    }

    public function testRedirectResponseIsNotFollowed() {
        $mockHandler = new MockHandler([
            new Response(302, ['Location' => 'https://tester.example/poc.html']),
            new Response(200, [], 'redirect target')
        ]);
        $client = new GuzzleHttpClient('https://collector.example', HandlerStack::create($mockHandler));

        $response = $client->request('GET', 'https://collector.example/api/v2/collector', ['allow_redirects' => false]);

        $this->assertEquals(302, $response->getStatusCode());
        $this->assertEquals(1, $mockHandler->count());
    }
}
