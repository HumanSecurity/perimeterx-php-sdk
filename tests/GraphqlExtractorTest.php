<?php

use Perimeterx\GraphqlExtractor;
use Perimeterx\GraphqlFields;
use Perimeterx\PerimeterxUtils;
use PerimeterxTests\TestUtils;

class GraphqlExtractorUtilsDouble extends PerimeterxUtils {
    public static function setInputStreamName($inputStreamName) {
        static::$inputStreamName = $inputStreamName;
    }
}

class GraphqlExtractorTest extends PHPUnit\Framework\TestCase {
    const TEMP_STREAM_NAME = "file://" . __DIR__ . "/graphql_tmp.txt";

    protected function setUp(): void {
        GraphqlExtractorUtilsDouble::setInputStreamName(self::TEMP_STREAM_NAME);
    }

    protected function tearDown(): void {
        GraphqlExtractorUtilsDouble::setInputStreamName("php://input");
        if (file_exists(self::TEMP_STREAM_NAME)) {
            unlink(self::TEMP_STREAM_NAME);
        }
    }

    /**
     * @dataProvider provideInvalidGraphqlBodies
     */
    public function testExtractGraphqlFieldsReturnsNullForInvalidBodies($body) {
        TestUtils::initializeRequest("POST", "/graphql", [], $body, self::TEMP_STREAM_NAME);
        // TestUtils skips writing empty bodies, so write the stream unconditionally.
        file_put_contents(self::TEMP_STREAM_NAME, $body);
        $result = GraphqlExtractor::ExtractGraphqlFields();
        $this->assertNull($result);
    }

    public function provideInvalidGraphqlBodies() {
        return [
            'json scalar int' => ['1'],
            'json scalar string' => ['"hello"'],
            'json scalar bool' => ['true'],
            'json null' => ['null'],
            'empty body' => [''],
            'invalid json' => ['{not json'],
            'missing query key' => ['{"foo":"bar"}'],
            'null query' => ['{"query":null}'],
            'array query' => ['{"query":[]}'],
            'int query' => ['{"query":123}'],
            'empty string query' => ['{"query":""}'],
            'non-string operationName without query' => ['{"operationName":123}'],
        ];
    }

    /**
     * @dataProvider provideValidGraphqlBodies
     */
    public function testExtractGraphqlFieldsParsesValidBodies($body, $expectedType, $expectedName) {
        TestUtils::initializeRequest("POST", "/graphql", [], $body, self::TEMP_STREAM_NAME);
        $result = GraphqlExtractor::ExtractGraphqlFields();
        $this->assertInstanceOf(GraphqlFields::class, $result);
        $this->assertEquals($expectedType, $result->getOperationType());
        $this->assertEquals($expectedName, $result->getOperationName());
    }

    public function provideValidGraphqlBodies() {
        return [
            'query with operationName' => [
                '{"query":"query GetUser { user { id } }","operationName":"GetUser"}',
                'query',
                'GetUser'
            ],
            'query without operationName' => [
                '{"query":"query GetUser { user { id } }"}',
                'query',
                'GetUser'
            ],
            'mutation without operationName' => [
                '{"query":"mutation DoThing { ok }"}',
                'mutation',
                'DoThing'
            ],
            'shorthand query' => [
                '{"query":"{ user { id } }"}',
                'query',
                ''
            ],
            'persisted query without query' => [
                '{"operationName":"GetUser","variables":{},"extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc"}}}',
                'query',
                'GetUser'
            ],
            'non-string query with operationName' => [
                '{"query":[],"operationName":"GetUser"}',
                'query',
                'GetUser'
            ],
        ];
    }
}
