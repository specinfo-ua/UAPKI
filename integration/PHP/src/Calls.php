<?php

declare(strict_types=1);

namespace Uapki;

/**
 * @internal A request to the library and its answer
 */
trait Calls
{
    abstract protected function send(string $request): string;

    /**
     * A request as it is in the JSON API: ['method' => ..., 'parameters' => ...]. Returns the whole answer, an error is not
     * thrown
     *
     * @param array<string, mixed> $request
     * @return array<string, mixed>
     */
    public function process(array $request): array
    {
        return json_decode($this->send(json_encode($request, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE)), true, 512, JSON_THROW_ON_ERROR);
    }

    protected function call(string $method, array $parameters, ?string $result = null): mixed
    {
        $method = explode('/', $method)[0]; // "LIST_TRUST_LISTS/updates": one more method of the wrapper for LIST_TRUST_LISTS
        [$method, $step] = explode('.', $method) + [1 => null]; // "BUILD_CMS_2PASS.step1": the parameters and the result are in "step1"
        $values = Codec::encodeFields($parameters);
        $answer = $this->process(['method' => $method, 'parameters' => $step === null ? $values : [$step => $values]]);

        $error = $answer['errorCode'] ?? 0x2001;
        $value = $answer['result'] ?? [];
        // With a report on the signatures the error only tells that they are not valid
        $hasReport = in_array($result, ['ValidationResult', 'AugmentResult'], true) && isset($value['signatureInfos']);
        if ($error !== 0 && !$hasReport) {
            throw new UapkiException($error, $answer['error'] ?? 'UAPKI_ERROR', Codec::decode($value ?: null, 'ErrorDetails?'));
        }
        if ($result === null) {
            return null;
        }
        if ($result === 'AugmentResult') {
            $value['errorCode'] = $error;
        }
        if ($step !== null) {
            $value = $value[$step] ?? [];
        }
        $parts = explode(': ', $result);
        return count($parts) === 1 ? Codec::decode($value, $result) : Codec::decode($value[$parts[0]] ?? null, $parts[1]);
    }
}
