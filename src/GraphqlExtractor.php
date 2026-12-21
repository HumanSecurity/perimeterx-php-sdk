<?php

namespace Perimeterx;

class GraphqlExtractor {
    /**
     * @return GraphqlFields
     */
    public static function ExtractGraphqlFields() {
        $postBody = json_decode(PerimeterxUtils::getPostRequestBody(), true);
        if (!is_array($postBody)) {
            return null;
        }

        $query = GraphqlExtractor::extractGraphqlQuery($postBody);
        $hasOperationName = isset($postBody['operationName']) && is_string($postBody['operationName']);
        if ($query === '' && !$hasOperationName) {
            return null;
        }

        $queryArray = preg_split('/[^A-Za-z0-9_]/', $query);

        $operationType = GraphqlExtractor::extractOperationType($query, $queryArray);
        $operationName = GraphqlExtractor::extractOperationName($postBody, $queryArray);

        return new GraphqlFields($operationType, $operationName);
    }

    private static function extractGraphqlQuery(&$postRequestBody) {
        if (!isset($postRequestBody['query']) || !is_string($postRequestBody['query'])) {
            return '';
        }

        return $postRequestBody['query'];
    }

    private static function extractOperationType(&$query, &$queryArray) {
        $isGraphqlShorthand = $query !== '' && $query[0] === '{';
        if ($isGraphqlShorthand) {
            return 'query';
        }

        $operationType = $queryArray[0];
        if (!in_array($operationType, ['query', 'mutation', 'subscription'])) {
            $operationType = 'query';
        }

        return $operationType;
    }

    private static function extractOperationName(&$postBody, &$queryArray) {
        if (array_key_exists('operationName', $postBody)) {
            return $postBody['operationName'];
        }

        if (!in_array($queryArray[0], ['query', 'mutation', 'subscription'])) {
            return $queryArray[0];
        }

        if (!empty($queryArray[1])) {
            return $queryArray[1];
        }

        return null;
    }
}