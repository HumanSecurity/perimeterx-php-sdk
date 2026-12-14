<?php

namespace PerimeterxTests;

use Perimeterx\Utils\GuzzleHttpClient;

/**
 * Real Guzzle client (URI resolution, redirect middleware) with a mock transport,
 * which is kept when setBaseUri() recreates the underlying client.
 */
class MockTransportGuzzleHttpClient extends GuzzleHttpClient {
    private $handlerStack;

    public function __construct($handlerStack) {
        $this->handlerStack = $handlerStack;
    }

    public function setBaseUri($baseUri) {
        parent::__construct($baseUri, $this->handlerStack);
    }
}
