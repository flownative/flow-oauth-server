<?php

declare(strict_types=1);

namespace Flownative\OAuth2\Server\Tests\Unit\Client;

use Doctrine\DBAL\Connection;
use Flownative\OAuth2\Server\Client\ClientRegistration;
use Flownative\OAuth2\Server\Client\InvalidClientMetadataException;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

class ClientRegistrationTest extends TestCase
{
    #[Test]
    public function aNameWithAFormatCharacterIsRefusedBeforeAnythingIsStored(): void
    {
        $connection = $this->createMock(Connection::class);
        $connection->expects(self::never())->method('executeStatement');

        $this->expectException(InvalidClientMetadataException::class);
        $this->expectExceptionCode(1796373081);
        new ClientRegistration($connection)->register(['client_name' => "Assistant \u{202E}tneilc", 'redirect_uris' => ['https://client.test/callback']], '192.0.2.1');
    }
}
