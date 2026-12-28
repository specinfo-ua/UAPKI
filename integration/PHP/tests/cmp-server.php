<?php

// A CMP server of SEARCH_CERTS for the tests: /found has the certificate, another address does not

declare(strict_types=1);

$der = static fn (int $tag, string $value): string => pack('CCn', $tag, 0x82, strlen($value)) . $value;
$found = $_SERVER['REQUEST_URI'] === '/found';
$data = pack('VV', 13, $found ? 1 : 9) . file_get_contents((string) getenv('CMP_BUNDLE'));
echo $der(0x30, hex2bin('06092a864886f70d010701') . $der(0xA0, $der(4, $data)));
