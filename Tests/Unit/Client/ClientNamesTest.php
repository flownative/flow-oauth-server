<?php

declare(strict_types=1);

namespace Flownative\OAuth2\Server\Tests\Unit\Client;

use Flownative\OAuth2\Server\Client\ClientNames;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

class ClientNamesTest extends TestCase
{
    /**
     * @return iterable<string, array{string}>
     */
    public static function namesWithHiddenCharacters(): iterable
    {
        yield 'a NUL byte' => ["Assistant\0"];
        yield 'an escape' => ["Assistant\x1b[2J"];
        yield 'a right-to-left override' => ["Assistant \u{202E}tneilc"];
        yield 'a left-to-right isolate' => ["Assistant \u{2066}x\u{2069}"];
        yield 'a zero-width space' => ["Assi\u{200B}stant"];
        yield 'a zero-width joiner' => ["Assi\u{200D}stant"];
        yield 'a line separator' => ["Assi\u{2028}stant"];
        yield 'a byte order mark' => ["\u{FEFF}Assistant"];
        yield 'bytes that are no UTF-8' => ["Assistant \xff"];
    }

    #[Test]
    #[DataProvider('namesWithHiddenCharacters')]
    public function aNameWithHiddenCharactersIsDetected(string $name): void
    {
        self::assertTrue(ClientNames::containsHiddenCharacters($name));
    }

    #[Test]
    public function aNameInAnyScriptHidesNothing(): void
    {
        foreach (['Assistant', 'Kalender für Mäuse', 'مساعد', '助手 2.0', 'Assistant 🐭'] as $name) {
            self::assertFalse(ClientNames::containsHiddenCharacters($name), $name);
        }
    }

    #[Test]
    public function aLongNameIsCutToTheMaximumLength(): void
    {
        $shortened = ClientNames::shortened('  ' . str_repeat('ä', 200) . '  ');

        self::assertSame(str_repeat('ä', ClientNames::MAXIMUM_LENGTH), $shortened);
    }

    #[Test]
    public function aNameIsTrimmedAlsoWhereItIsCut(): void
    {
        self::assertSame(str_repeat('a', 79), ClientNames::shortened(str_repeat('a', 79) . ' tail'));
        self::assertSame('Assistant', ClientNames::shortened(" Assistant\t"));
    }

    #[Test]
    public function noNameGivesNull(): void
    {
        self::assertNull(ClientNames::shortened(null));
        self::assertNull(ClientNames::shortened('   '));
        self::assertNull(ClientNames::shortened(['Assistant']));
    }
}
