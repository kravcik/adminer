<?php

declare(strict_types=1);

$token = file_get_contents(__DIR__ . DIRECTORY_SEPARATOR . 'apitoken.txt');

return [
	new AdminerSqlGemini(trim($token), 'gemini-2.5-flash'),
	new AdminerLoginWithoutCredentials(),
	new AdminerTableStructure(),
	new AdminerTablesFilter(),
	new AdminerJsonColumn(),
	new AdminerDotJs(),
	new AdminerDumpAnonymize(),
	new AdminerDumpJson(),
	new AdminerDumpPhpPrototype(),
	new AdminerAutocomplete(),
	new AdminerRemoteColor()
];
