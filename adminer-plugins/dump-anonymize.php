<?php

/**
 * Export database data with column anonymization (via @anon:<method> comments or column-name heuristics).
 *
 * Supported methods: null, hash, email, mask, name, off.
 * Supported drivers: MySQL / MariaDB, PostgreSQL.
 *
 * Note: Register this plugin BEFORE other dumpData plugins (such as AdminerDumpJson)
 * in adminer-plugins.php so it can rewrite the query before delegating.
 */
class AdminerDumpAnonymize
{
	public const METHODS = ['null', 'hash', 'email', 'mask', 'name'];

	public const DEFAULT_NAME_RULES = [
		// Email
		'email' => 'email',
		'e_mail' => 'email',
		'*_email' => 'email',
		// Phone
		'phone' => 'mask',
		'tel' => 'mask',
		'mobile' => 'mask',
		'*_phone' => 'mask',
		// Personal name (plain "name" intentionally excluded)
		'firstname' => 'name',
		'first_name' => 'name',
		'lastname' => 'name',
		'last_name' => 'name',
		'surname' => 'name',
		// IP address
		'ip' => 'null',
		'ip_address' => 'null',
		'*_ip' => 'null',
		// Password
		'password' => 'null',
		'passwd' => 'null',
		'pass_hash' => 'null',
		// Sensitive identifiers
		'iban' => 'hash',
		'account_number' => 'hash',
		'birth_number' => 'hash',
		'rodne_cislo' => 'hash',
	];

	private string $salt;
	private bool $enableHeuristics;
	private array $extraNameRules;
	private bool $sqlHeaderPrinted = false;


	public function __construct(
		string $salt = 'adminer-dump-anonymize-salt',
		bool $enableHeuristics = true,
		array $extraNameRules = []
	) {
		$this->salt = $salt;
		$this->enableHeuristics = $enableHeuristics;
		$this->extraNameRules = $extraNameRules;
	}


	public function dumpPrint()
	{
		if (!isset($_GET['dump'])) {
			return;
		}

		echo '<input type="hidden" name="anonymize" value="0" disabled id="adminer-dump-anonymize-flag">';
		echo '<input type="submit" value="Export s anonymizací" id="adminer-dump-anonymize-btn" style="margin-left:.5em">';
		echo Adminer\script(<<<'JS'
(function () {
	function init() {
		var btn = document.getElementById('adminer-dump-anonymize-btn');
		var flag = document.getElementById('adminer-dump-anonymize-flag');
		if (!btn || !flag || !btn.form) {
			return;
		}
		var form = btn.form;
		var stdBtn = null;
		var inputs = form.querySelectorAll('input[type="submit"]');
		for (var i = 0; i < inputs.length; i++) {
			if (inputs[i] !== btn) {
				stdBtn = inputs[i];
				break;
			}
		}
		if (stdBtn && stdBtn.parentNode) {
			var space = document.createTextNode(' ');
			stdBtn.parentNode.insertBefore(btn, stdBtn.nextSibling);
			stdBtn.parentNode.insertBefore(space, btn);
		}
		btn.addEventListener('click', function () {
			flag.disabled = false;
			flag.value = '1';
		});
		if (stdBtn) {
			stdBtn.addEventListener('click', function () {
				flag.disabled = true;
				flag.value = '0';
			});
		}
		form.addEventListener('submit', function (e) {
			if (e.submitter && e.submitter !== btn) {
				flag.disabled = true;
				flag.value = '0';
			}
		});
	}
	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', init);
	} else {
		init();
	}
})();
JS);
	}


	public function dumpHeaders($identifier, $multi_table = false)
	{
		if (!$this->isAnonymizeEnabled()) {
			return null;
		}

		$this->assertSupportedDriver();
		return null;
	}


	public function dumpDatabase($db)
	{
		if (!$this->isAnonymizeEnabled()) {
			return null;
		}

		$this->assertSupportedDriver();
		$this->printSqlHeaderOnce();
		return null;
	}


	public function dumpData($table, $style, $query, array $select = [], array $where = [], array $group = [], array $order = [])
	{
		if (!$this->isAnonymizeEnabled()) {
			return null;
		}

		if (!$style) {
			return true;
		}

		$this->assertSupportedDriver();
		$this->printSqlHeaderOnce();

		if ($table === '' || $table === null) {
			$this->abortWithError('Anonymized export requires a table context (arbitrary SQL query export is not supported).');
		}

		try {
			$anonQuery = $this->buildAnonymizedQuery((string) $table, (string) $query, $select, $where, $group, $order);
		} catch (\Throwable $e) {
			$this->abortWithError("Table '$table': " . $e->getMessage());
		}

		// Delegate to other dumpData plugins first (e.g. AdminerDumpJson, AdminerDumpPhpPrototype)
		$adminer = Adminer\adminer();
		if ($adminer instanceof Adminer\Plugins) {
			foreach ($adminer->plugins as $plugin) {
				if ($plugin === $this) {
					continue;
				}
				if (method_exists($plugin, 'dumpData')) {
					$result = $plugin->dumpData($table, $style, $anonQuery, $select, $where, $group, $order);
					if ($result !== null) {
						return $result;
					}
				}
			}
		}

		// Delegate to Adminer's original core dumpData implementation
		(new Adminer\Adminer())->dumpData($table, $style, $anonQuery);
		return true;
	}


	private function isAnonymizeEnabled(): bool
	{
		return !empty($_POST['anonymize']);
	}


	private function assertSupportedDriver(): void
	{
		$jush = defined('Adminer\JUSH') ? Adminer\JUSH : '';
		if ($jush !== 'sql' && $jush !== 'pgsql') {
			$driver = defined('Adminer\DRIVER') ? Adminer\DRIVER : 'unknown';
			$this->abortWithError("Unsupported database driver '$driver' (jush: '$jush'). Only MySQL/MariaDB and PostgreSQL are supported.");
		}
	}


	private function printSqlHeaderOnce(): void
	{
		if (!$this->sqlHeaderPrinted && preg_match('~sql~', (string) ($_POST['format'] ?? ''))) {
			echo "-- Anonymized export (AdminerDumpAnonymize)\n\n";
			$this->sqlHeaderPrinted = true;
		}
	}


	private function abortWithError(string $message): never
	{
		$safeMessage = str_replace(["\r", "\n"], ' ', $message);
		if (!headers_sent()) {
			http_response_code(500);
			header('Content-Type: text/plain; charset=utf-8');
		}
		if (preg_match('~sql~', (string) ($_POST['format'] ?? ''))) {
			echo "\n-- ERROR (AdminerDumpAnonymize): $safeMessage\n";
		} else {
			echo "\nERROR (AdminerDumpAnonymize): $safeMessage\n";
		}
		exit;
	}


	private function buildAnonymizedQuery(
		string $table,
		string $query,
		array $select,
		array $where,
		array $group,
		array $order
	): string {
		$fields = Adminer\fields($table);
		if (!$fields) {
			throw new \RuntimeException('Could not read table columns.');
		}

		$methodsByColumn = [];
		foreach ($fields as $colName => $field) {
			$methodsByColumn[$colName] = $this->resolveColumnMethod($colName, $field);
		}

		$uniqueColumns = $this->findUniqueColumns($table, $fields);
		$pkColumns = $this->findSafePrimaryKeyColumns($fields, $methodsByColumn);
		$driver = Adminer\JUSH;

		// MariaDB stores JSON columns as longtext with CHECK (json_valid(`col`))
		if ($driver === 'sql' && (Adminer\connection()->flavor ?? '') === 'maria') {
			$hasLongtext = false;
			foreach ($fields as $colName => $field) {
				if ($methodsByColumn[$colName] !== null && strtolower((string) ($field['type'] ?? '')) === 'longtext') {
					$hasLongtext = true;
					break;
				}
			}
			if ($hasLongtext) {
				foreach (Adminer\driver()->checkConstraints($table) as $clause) {
					if (preg_match('/\bjson_valid\s*\(\s*`((?:[^`]|``)+)`\s*\)/i', (string) $clause, $m)) {
						$jsonCol = str_replace('``', '`', $m[1]);
						if (isset($fields[$jsonCol])) {
							$fields[$jsonCol]['type'] = 'json';
						}
					}
				}
			}
		}

		$cachedActualMaxPkLen = null;
		$actualMaxPkLenQueried = false;

		$useAllColumns = !$select || in_array('*', $select, true);
		$expressions = [];

		if ($useAllColumns) {
			foreach ($fields as $colName => $field) {
				$expressions[] = $this->buildColumnSelectItem(
					$table,
					$colName,
					$field,
					$fields,
					$methodsByColumn[$colName],
					$pkColumns,
					array_key_exists($colName, $uniqueColumns),
					$uniqueColumns[$colName] ?? null,
					$driver,
					$cachedActualMaxPkLen,
					$actualMaxPkLenQueried
				);
			}
		} else {
			foreach ($select as $item) {
				$unescaped = Adminer\idf_unescape(trim((string) $item));
				if (!array_key_exists($unescaped, $fields)) {
					throw new \RuntimeException("Cannot safely anonymize custom SELECT expression '$item'.");
				}
				$expressions[] = $this->buildColumnSelectItem(
					$table,
					$unescaped,
					$fields[$unescaped],
					$fields,
					$methodsByColumn[$unescaped],
					$pkColumns,
					array_key_exists($unescaped, $uniqueColumns),
					$uniqueColumns[$unescaped] ?? null,
					$driver,
					$cachedActualMaxPkLen,
					$actualMaxPkLenQueried
				);
			}
		}

		if (!$expressions) {
			throw new \RuntimeException('No columns selected for export.');
		}

		$tail = $this->buildQueryTail($query, $where, $group, $order);

		return 'SELECT ' . implode(', ', $expressions) . ' FROM ' . Adminer\table($table) . $tail;
	}


	private function buildQueryTail(string $query, array $where, array $group, array $order): string
	{
		if ($query !== '') {
			if (preg_match('/\bUNION\b/i', $query)) {
				throw new \RuntimeException('UNION queries are not supported for anonymized export.');
			}
			$idf = '(?:`(?:[^`]|``)+`|"(?:[^"]|"")+"|\w+)';
			$pattern = '/^\s*SELECT\b[\s\S]*?\bFROM\s+'
				. $idf . '(?:\.' . $idf . ')*'
				. '(?:\s+(?:AS\s+)?(?:`(?:[^`]|``)+`|"(?:[^"]|"")+"|(?!WHERE\b|GROUP\b|HAVING\b|ORDER\b|LIMIT\b|FOR\b|LOCK\b)\w+))?'
				. '(\s*(?:(?:WHERE|GROUP|HAVING|ORDER|LIMIT|FOR|LOCK)\b[\s\S]*)?)$/i';
			if (!preg_match($pattern, $query, $m)) {
				throw new \RuntimeException('Could not parse source SELECT query safely.');
			}
			return $m[1];
		}

		$tail = '';
		if ($where) {
			$tail .= ' WHERE ' . implode(' AND ', $where);
		}
		if ($group) {
			$tail .= ' GROUP BY ' . implode(', ', $group);
		}
		if ($order) {
			$tail .= ' ORDER BY ' . implode(', ', $order);
		}
		return $tail;
	}


	private function resolveColumnMethod(string $colName, array $field): ?string
	{
		$comment = (string) ($field['comment'] ?? '');
		if (preg_match('/@anon:([a-z0-9_-]+)/i', $comment, $m)) {
			$method = strtolower($m[1]);
			if ($method === 'off') {
				return null;
			}
			if (!in_array($method, self::METHODS, true)) {
				throw new \RuntimeException("Unknown anonymization method '@anon:$method' on column '$colName'.");
			}
			return $method;
		}

		// Extra name rules (take precedence over default heuristics)
		foreach ($this->extraNameRules as $pattern => $method) {
			if ($this->matchesColumnPattern($colName, (string) $pattern)) {
				$method = strtolower((string) $method);
				if ($method === 'off') {
					return null;
				}
				if (!in_array($method, self::METHODS, true)) {
					throw new \RuntimeException("Unknown anonymization method '$method' in extraNameRules for pattern '$pattern'.");
				}
				return $method;
			}
		}

		if (!$this->enableHeuristics) {
			return null;
		}

		foreach (self::DEFAULT_NAME_RULES as $pattern => $method) {
			if ($this->matchesColumnPattern($colName, $pattern)) {
				return $method;
			}
		}

		return null;
	}


	private function matchesColumnPattern(string $colName, string $pattern): bool
	{
		$regex = '~^' . str_replace('\*', '.*', preg_quote($pattern, '~')) . '$~i';
		return (bool) preg_match($regex, $colName);
	}


	/**
	 * Returns map of columnName => minimum prefix index length (int|null) for all columns
	 * participating in any PRIMARY or UNIQUE index (single- or multi-column).
	 *
	 * @return array<string, ?int>
	 */
	private function findUniqueColumns(string $table, array $fields): array
	{
		$unique = [];
		foreach (Adminer\indexes($table) as $index) {
			$type = strtoupper((string) ($index['type'] ?? ''));
			if ($type !== 'UNIQUE' && $type !== 'PRIMARY') {
				continue;
			}
			$columns = $index['columns'] ?? [];
			$lengths = $index['lengths'] ?? [];
			foreach ($columns as $i => $colName) {
				if (!is_string($colName) || !array_key_exists($colName, $fields)) {
					continue;
				}
				$prefixLen = (isset($lengths[$i]) && preg_match('/^\d+$/', (string) $lengths[$i]) && (int) $lengths[$i] > 0)
					? (int) $lengths[$i]
					: null;
				if (!array_key_exists($colName, $unique)) {
					$unique[$colName] = $prefixLen;
				} elseif ($prefixLen !== null) {
					$unique[$colName] = $unique[$colName] === null ? $prefixLen : min($unique[$colName], $prefixLen);
				}
			}
		}

		foreach ($fields as $colName => $field) {
			if (!empty($field['primary']) && !array_key_exists($colName, $unique)) {
				$unique[$colName] = null;
			}
		}

		return $unique;
	}


	private function findSafePrimaryKeyColumns(array $fields, array $methodsByColumn): array
	{
		$pk = [];
		foreach ($fields as $colName => $field) {
			if (!empty($field['primary'])) {
				// Never use a PK column in generated values if that PK column itself is anonymized
				if ($methodsByColumn[$colName] !== null) {
					return [];
				}
				$pk[] = $colName;
			}
		}
		return $pk;
	}


	private function buildColumnSelectItem(
		string $table,
		string $colName,
		array $field,
		array $fields,
		?string $method,
		array $pkColumns,
		bool $isUnique,
		?int $uniquePrefixLen,
		string $driver,
		?int &$cachedActualMaxPkLen,
		bool &$actualMaxPkLenQueried
	): string {
		$escapedCol = Adminer\idf_escape($colName);
		if ($method === null) {
			$converted = Adminer\convert_field($field);
			return $converted ? "$converted AS $escapedCol" : $escapedCol;
		}

		$expr = $this->buildAnonymizeExpression(
			$table,
			$colName,
			$field,
			$fields,
			$method,
			$pkColumns,
			$isUnique,
			$uniquePrefixLen,
			$driver,
			$cachedActualMaxPkLen,
			$actualMaxPkLenQueried
		);
		return "$expr AS $escapedCol";
	}


	private function buildAnonymizeExpression(
		string $table,
		string $colName,
		array $field,
		array $fields,
		string $method,
		array $pkColumns,
		bool $isUnique,
		?int $uniquePrefixLen,
		string $driver,
		?int &$cachedActualMaxPkLen,
		bool &$actualMaxPkLenQueried
	): string {
		$col = Adminer\idf_escape($colName);
		$maxLen = $this->getStringMaxLength($field);
		$effectiveMaxLen = $this->getEffectiveMaxLength($field, $uniquePrefixLen);
		$qSalt = Adminer\q($this->salt);

		switch ($method) {
			case 'null':
				if ($isUnique && (empty($field['null']) || !empty($field['primary']))) {
					throw new \RuntimeException(
						"Column '$colName' is a NOT NULL / PRIMARY column in a PRIMARY/UNIQUE index and cannot be anonymized with 'null' without risking duplicate keys. Add '@anon:off' or use a unique-safe method."
					);
				}
				return $this->buildNullExpression($field, $driver);

			case 'hash':
				if ($isUnique) {
					return $this->buildUniqueHashExpression(
						$table,
						$colName,
						$col,
						$field,
						$fields,
						$pkColumns,
						$effectiveMaxLen,
						$qSalt,
						$driver,
						$cachedActualMaxPkLen,
						$actualMaxPkLenQueried
					);
				}
				$hashExpr = $this->buildHashRawExpression($col, $qSalt, $driver);
				if ($maxLen !== null && $maxLen < 64) {
					$hashExpr = "LEFT($hashExpr, $maxLen)";
				}
				return "CASE WHEN $col IS NULL THEN NULL ELSE $hashExpr END";

			case 'email':
				if ($isUnique) {
					return $this->buildUniqueEmailExpression(
						$table,
						$colName,
						$col,
						$field,
						$fields,
						$pkColumns,
						$effectiveMaxLen,
						$qSalt,
						$driver,
						$cachedActualMaxPkLen,
						$actualMaxPkLenQueried
					);
				}
				$idExpr = $this->buildIdentifierExpression($col, $qSalt, $pkColumns, $driver, 12);
				if ($maxLen !== null && $maxLen < 17) {
					$emailExpr = $driver === 'pgsql'
						? "LEFT('user' || $idExpr || '@example.com', $maxLen)"
						: "LEFT(CONCAT('user', $idExpr, '@example.com'), $maxLen)";
				} else {
					if ($maxLen !== null) {
						$idBudget = $maxLen - 16; // strlen('user') + strlen('@example.com')
						$idExpr = "LEFT($idExpr, $idBudget)";
					}
					$emailExpr = $driver === 'pgsql'
						? "'user' || $idExpr || '@example.com'"
						: "CONCAT('user', $idExpr, '@example.com')";
				}
				return "CASE WHEN $col IS NULL THEN NULL ELSE $emailExpr END";

			case 'mask':
				if ($isUnique) {
					return $this->buildUniqueMaskExpression(
						$table,
						$colName,
						$col,
						$field,
						$fields,
						$pkColumns,
						$effectiveMaxLen,
						$qSalt,
						$driver,
						$cachedActualMaxPkLen,
						$actualMaxPkLenQueried
					);
				}
				if ($this->isNumericField($field)) {
					return $this->buildNumericMaskExpression($col, $field, $driver);
				}
				if (!$this->isStringField($field)) {
					return $this->buildNullExpression($field, $driver);
				}
				return "CASE WHEN $col IS NULL THEN NULL ELSE " . $this->buildStringMaskRawExpression($col, $driver) . ' END';

			case 'name':
				if ($isUnique) {
					return $this->buildUniqueNameExpression(
						$table,
						$colName,
						$col,
						$field,
						$fields,
						$pkColumns,
						$effectiveMaxLen,
						$qSalt,
						$driver,
						$cachedActualMaxPkLen,
						$actualMaxPkLenQueried
					);
				}
				$idExpr = $this->buildIdentifierExpression($col, $qSalt, $pkColumns, $driver, 8);
				$nameExpr = $driver === 'pgsql'
					? "'Name ' || $idExpr"
					: "CONCAT('Name ', $idExpr)";
				if ($maxLen !== null) {
					$nameExpr = "LEFT($nameExpr, $maxLen)";
				}
				return "CASE WHEN $col IS NULL THEN NULL ELSE $nameExpr END";

			default:
				throw new \RuntimeException("Unhandled anonymization method '$method'.");
		}
	}


	private function buildStringMaskRawExpression(string $col, string $driver): string
	{
		if ($driver === 'pgsql') {
			$textCol = "{$col}::text";
			return "CASE WHEN CHAR_LENGTH($textCol) <= 4 THEN REPEAT('*', CHAR_LENGTH($textCol)) "
				. "ELSE LEFT($textCol, 1) || REPEAT('*', CHAR_LENGTH($textCol) - 4) || RIGHT($textCol, 3) END";
		}
		return "CASE WHEN CHAR_LENGTH($col) <= 4 THEN REPEAT('*', CHAR_LENGTH($col)) "
			. "ELSE CONCAT(LEFT($col, 1), REPEAT('*', CHAR_LENGTH($col) - 4), RIGHT($col, 3)) END";
	}


	private function buildNumericMaskExpression(string $col, array $field, string $driver): string
	{
		$type = strtolower((string) ($field['type'] ?? ''));

		if ($driver === 'pgsql') {
			if (preg_match('~^(' . Adminer\int_type() . '|serial|bigserial|smallserial)$~i', $type)) {
				$digits = "LTRIM({$col}::text, '-')";
				$maskedStr = "(CASE WHEN $col < 0 THEN '-' ELSE '' END || LEFT($digits, 1) || REPEAT('0', CHAR_LENGTH($digits) - 4) || RIGHT($digits, 3))";
				$pgCast = ($type === 'smallint' || $type === 'int2' || $type === 'smallserial')
					? 'smallint'
					: (($type === 'integer' || $type === 'int' || $type === 'int4' || $type === 'serial') ? 'integer' : 'bigint');
				return "CASE WHEN $col IS NULL THEN NULL WHEN CHAR_LENGTH($digits) <= 4 THEN 0::$pgCast ELSE ($maskedStr)::$pgCast END";
			}

			if (preg_match('~^(decimal|numeric|number|(small)?money)$~i', $type)) {
				$numCol = preg_match('~money$~i', $type) ? "{$col}::numeric" : $col;
				$digits = "LTRIM(TRUNC($numCol)::text, '-')";
				$maskedStr = "(CASE WHEN $numCol < 0 THEN '-' ELSE '' END || LEFT($digits, 1) || REPEAT('0', CHAR_LENGTH($digits) - 4) || RIGHT($digits, 3))";
				$pgCast = preg_match('~money$~i', $type) ? $type : 'numeric';
				return "CASE WHEN $col IS NULL THEN NULL WHEN CHAR_LENGTH($digits) <= 4 THEN (0::numeric)::$pgCast ELSE (($maskedStr)::numeric)::$pgCast END";
			}

			$digits = "LTRIM(TRUNC({$col}::numeric)::text, '-')";
			$maskedStr = "(CASE WHEN $col < 0 THEN '-' ELSE '' END || LEFT($digits, 1) || REPEAT('0', CHAR_LENGTH($digits) - 4) || RIGHT($digits, 3))";
			$pgCast = ($type === 'real' || $type === 'float4') ? 'real' : 'double precision';
			return "CASE WHEN $col IS NULL THEN NULL WHEN CHAR_LENGTH($digits) <= 4 THEN 0::$pgCast ELSE ($maskedStr)::$pgCast END";
		}

		// MySQL / MariaDB
		if (preg_match('~^' . Adminer\int_type() . '$~i', $type)) {
			$digits = "TRIM(LEADING '-' FROM CAST($col AS CHAR))";
			$maskedStr = "CONCAT(CASE WHEN $col < 0 THEN '-' ELSE '' END, LEFT($digits, 1), REPEAT('0', CHAR_LENGTH($digits) - 4), RIGHT($digits, 3))";
			$castType = !empty($field['unsigned']) ? 'UNSIGNED' : 'SIGNED';
			return "CASE WHEN $col IS NULL THEN NULL WHEN CHAR_LENGTH($digits) <= 4 THEN 0 ELSE CAST($maskedStr AS $castType) END";
		}

		if (preg_match('~^(decimal|numeric|number)$~i', $type)) {
			$digits = "SUBSTRING_INDEX(TRIM(LEADING '-' FROM CAST(TRUNCATE($col, 0) AS CHAR)), '.', 1)";
			$maskedStr = "CONCAT(CASE WHEN $col < 0 THEN '-' ELSE '' END, LEFT($digits, 1), REPEAT('0', CHAR_LENGTH($digits) - 4), RIGHT($digits, 3))";
			$length = (string) ($field['length'] ?? '');
			$decType = preg_match('/^\d+(?:,\d+)?$/', $length) ? "DECIMAL($length)" : 'DECIMAL(65, 0)';
			return "CASE WHEN $col IS NULL THEN NULL WHEN CHAR_LENGTH($digits) <= 4 THEN CAST(0 AS $decType) ELSE CAST($maskedStr AS $decType) END";
		}

		$digits = "TRIM(LEADING '-' FROM CAST(CAST(TRUNCATE($col, 0) AS DECIMAL(65, 0)) AS CHAR))";
		$maskedStr = "CONCAT(CASE WHEN $col < 0 THEN '-' ELSE '' END, LEFT($digits, 1), REPEAT('0', CHAR_LENGTH($digits) - 4), RIGHT($digits, 3))";
		return "CASE WHEN $col IS NULL THEN NULL WHEN CHAR_LENGTH($digits) <= 4 THEN 0 ELSE ($maskedStr + 0e0) END";
	}


	private function buildUniqueMaskExpression(
		string $table,
		string $colName,
		string $col,
		array $field,
		array $fields,
		array $pkColumns,
		?int $effectiveMaxLen,
		string $qSalt,
		string $driver,
		?int &$cachedActualMaxPkLen,
		bool &$actualMaxPkLenQueried
	): string {
		if ($this->isNumericField($field)) {
			throw new \RuntimeException(
				"Column '$colName' is a numeric column in a PRIMARY/UNIQUE index and cannot be masked uniquely. Add '@anon:off' to its comment to skip anonymization."
			);
		}
		if (!$this->isStringField($field)) {
			throw new \RuntimeException(
				"Column '$colName' is a non-string column in a PRIMARY/UNIQUE index and cannot be masked uniquely. Add '@anon:off' to its comment to skip anonymization."
			);
		}

		$hashExpr = $this->buildHashRawExpression($col, $qSalt, $driver);

		if ($pkColumns) {
			$pkExpr = $this->buildPkExpression($pkColumns, $driver);
			$suffixExpr = $driver === 'pgsql' ? "'#' || $pkExpr" : "CONCAT('#', $pkExpr)";
			$baseMask = $this->buildStringMaskRawExpression($col, $driver);

			if ($effectiveMaxLen === null) {
				$maskedWithSuffix = $driver === 'pgsql'
					? "($baseMask) || $suffixExpr"
					: "CONCAT($baseMask, $suffixExpr)";
				return "CASE WHEN $col IS NULL THEN NULL ELSE $maskedWithSuffix END";
			}

			if ($this->pkFitsInLength($table, $pkColumns, $fields, $pkExpr, $effectiveMaxLen - 1, $cachedActualMaxPkLen, $actualMaxPkLenQueried)) {
				$colLen = $driver === 'pgsql' ? "CHAR_LENGTH({$col}::text)" : "CHAR_LENGTH($col)";
				$maskedWithSuffix = $driver === 'pgsql'
					? "($baseMask) || $suffixExpr"
					: "CONCAT($baseMask, $suffixExpr)";
				$fallbackExpr = $effectiveMaxLen >= 64 ? $hashExpr : $suffixExpr;
				return "CASE WHEN $col IS NULL THEN NULL "
					. "WHEN $colLen + CHAR_LENGTH($suffixExpr) <= $effectiveMaxLen THEN $maskedWithSuffix "
					. "ELSE $fallbackExpr END";
			}

			if ($this->pkFitsInLength($table, $pkColumns, $fields, $pkExpr, $effectiveMaxLen, $cachedActualMaxPkLen, $actualMaxPkLenQueried)) {
				return "CASE WHEN $col IS NULL THEN NULL ELSE $pkExpr END";
			}

			if ($effectiveMaxLen >= 64) {
				return "CASE WHEN $col IS NULL THEN NULL ELSE $hashExpr END";
			}

			throw new \RuntimeException(
				"Column '$colName' is in a PRIMARY/UNIQUE index with max length $effectiveMaxLen: cannot fit masked value with PK suffix, bare PK, or full 64-char hash. Add '@anon:off' or widen the column."
			);
		}

		if ($effectiveMaxLen === null || $effectiveMaxLen >= 64) {
			return "CASE WHEN $col IS NULL THEN NULL ELSE $hashExpr END";
		}

		throw new \RuntimeException(
			"Column '$colName' is in a PRIMARY/UNIQUE index with max length $effectiveMaxLen and table '$table' has no usable primary key; a full 64-char salted hash does not fit. Add '@anon:off' or widen the column."
		);
	}


	private function buildUniqueHashExpression(
		string $table,
		string $colName,
		string $col,
		array $field,
		array $fields,
		array $pkColumns,
		?int $effectiveMaxLen,
		string $qSalt,
		string $driver,
		?int &$cachedActualMaxPkLen,
		bool &$actualMaxPkLenQueried
	): string {
		if (!$this->isStringField($field)) {
			throw new \RuntimeException(
				"Column '$colName' is a non-string column in a PRIMARY/UNIQUE index and cannot be anonymized with 'hash' uniquely. Add '@anon:off' to skip anonymization."
			);
		}

		$hashExpr = $this->buildHashRawExpression($col, $qSalt, $driver);
		if ($effectiveMaxLen === null || $effectiveMaxLen >= 64) {
			return "CASE WHEN $col IS NULL THEN NULL ELSE $hashExpr END";
		}

		if ($pkColumns) {
			$pkExpr = $this->buildPkExpression($pkColumns, $driver);
			if ($this->pkFitsInLength($table, $pkColumns, $fields, $pkExpr, $effectiveMaxLen - 1, $cachedActualMaxPkLen, $actualMaxPkLenQueried)) {
				$suffixExpr = $driver === 'pgsql' ? "'#' || $pkExpr" : "CONCAT('#', $pkExpr)";
				$uniqueHashExpr = $driver === 'pgsql'
					? "LEFT($hashExpr, $effectiveMaxLen - CHAR_LENGTH($suffixExpr)) || $suffixExpr"
					: "CONCAT(LEFT($hashExpr, $effectiveMaxLen - CHAR_LENGTH($suffixExpr)), $suffixExpr)";
				return "CASE WHEN $col IS NULL THEN NULL ELSE $uniqueHashExpr END";
			}
			if ($this->pkFitsInLength($table, $pkColumns, $fields, $pkExpr, $effectiveMaxLen, $cachedActualMaxPkLen, $actualMaxPkLenQueried)) {
				return "CASE WHEN $col IS NULL THEN NULL ELSE $pkExpr END";
			}
			throw new \RuntimeException(
				"Column '$colName' is in a PRIMARY/UNIQUE index with max length $effectiveMaxLen: neither full 64-char hash nor PK-based value fits. Add '@anon:off' or widen the column."
			);
		}

		throw new \RuntimeException(
			"Column '$colName' is in a PRIMARY/UNIQUE index with max length $effectiveMaxLen and table '$table' has no usable primary key; a truncated hash is not guaranteed unique and a full 64-char hash does not fit. Add '@anon:off' or widen the column."
		);
	}


	private function buildUniqueNameExpression(
		string $table,
		string $colName,
		string $col,
		array $field,
		array $fields,
		array $pkColumns,
		?int $effectiveMaxLen,
		string $qSalt,
		string $driver,
		?int &$cachedActualMaxPkLen,
		bool &$actualMaxPkLenQueried
	): string {
		if (!$this->isStringField($field)) {
			throw new \RuntimeException(
				"Column '$colName' is a non-string column in a PRIMARY/UNIQUE index and cannot be anonymized with 'name' uniquely. Add '@anon:off' to skip anonymization."
			);
		}

		$hashExpr = $this->buildHashRawExpression($col, $qSalt, $driver);

		if ($pkColumns) {
			$pkExpr = $this->buildPkExpression($pkColumns, $driver);
			if ($effectiveMaxLen === null || $this->pkFitsInLength($table, $pkColumns, $fields, $pkExpr, $effectiveMaxLen - 5, $cachedActualMaxPkLen, $actualMaxPkLenQueried)) {
				$nameExpr = $driver === 'pgsql' ? "'Name ' || $pkExpr" : "CONCAT('Name ', $pkExpr)";
				return "CASE WHEN $col IS NULL THEN NULL ELSE $nameExpr END";
			}
			if ($this->pkFitsInLength($table, $pkColumns, $fields, $pkExpr, $effectiveMaxLen, $cachedActualMaxPkLen, $actualMaxPkLenQueried)) {
				return "CASE WHEN $col IS NULL THEN NULL ELSE $pkExpr END";
			}
			if ($effectiveMaxLen >= 64) {
				return "CASE WHEN $col IS NULL THEN NULL ELSE $hashExpr END";
			}
			throw new \RuntimeException(
				"Column '$colName' is in a PRIMARY/UNIQUE index with max length $effectiveMaxLen: neither 'Name <pk>', bare PK, nor full 64-char hash fits. Add '@anon:off' or widen the column."
			);
		}

		if ($effectiveMaxLen === null || $effectiveMaxLen >= 69) {
			$nameExpr = $driver === 'pgsql' ? "'Name ' || $hashExpr" : "CONCAT('Name ', $hashExpr)";
			return "CASE WHEN $col IS NULL THEN NULL ELSE $nameExpr END";
		}
		if ($effectiveMaxLen >= 64) {
			return "CASE WHEN $col IS NULL THEN NULL ELSE $hashExpr END";
		}

		throw new \RuntimeException(
			"Column '$colName' is in a PRIMARY/UNIQUE index with max length $effectiveMaxLen and table '$table' has no usable primary key; a truncated hash is not guaranteed unique and a full 64-char hash does not fit. Add '@anon:off' or widen the column."
		);
	}


	private function buildUniqueEmailExpression(
		string $table,
		string $colName,
		string $col,
		array $field,
		array $fields,
		array $pkColumns,
		?int $effectiveMaxLen,
		string $qSalt,
		string $driver,
		?int &$cachedActualMaxPkLen,
		bool &$actualMaxPkLenQueried
	): string {
		if (!$this->isStringField($field)) {
			throw new \RuntimeException(
				"Column '$colName' is a non-string column in a PRIMARY/UNIQUE index and cannot be anonymized with 'email' uniquely. Add '@anon:off' to skip anonymization."
			);
		}

		$hashExpr = $this->buildHashRawExpression($col, $qSalt, $driver);

		if ($pkColumns) {
			$pkExpr = $this->buildPkExpression($pkColumns, $driver);
			if ($effectiveMaxLen === null || $this->pkFitsInLength($table, $pkColumns, $fields, $pkExpr, $effectiveMaxLen - 16, $cachedActualMaxPkLen, $actualMaxPkLenQueried)) {
				$emailExpr = $driver === 'pgsql'
					? "'user' || $pkExpr || '@example.com'"
					: "CONCAT('user', $pkExpr, '@example.com')";
				return "CASE WHEN $col IS NULL THEN NULL ELSE $emailExpr END";
			}
			if ($this->pkFitsInLength($table, $pkColumns, $fields, $pkExpr, $effectiveMaxLen, $cachedActualMaxPkLen, $actualMaxPkLenQueried)) {
				return "CASE WHEN $col IS NULL THEN NULL ELSE $pkExpr END";
			}
			if ($effectiveMaxLen >= 64) {
				return "CASE WHEN $col IS NULL THEN NULL ELSE $hashExpr END";
			}
			throw new \RuntimeException(
				"Column '$colName' is in a PRIMARY/UNIQUE index with max length $effectiveMaxLen: neither 'user<pk>@example.com', bare PK, nor full 64-char hash fits. Add '@anon:off' or widen the column."
			);
		}

		if ($effectiveMaxLen === null || $effectiveMaxLen >= 80) {
			$emailExpr = $driver === 'pgsql'
				? "'user' || $hashExpr || '@example.com'"
				: "CONCAT('user', $hashExpr, '@example.com')";
			return "CASE WHEN $col IS NULL THEN NULL ELSE $emailExpr END";
		}
		if ($effectiveMaxLen >= 64) {
			return "CASE WHEN $col IS NULL THEN NULL ELSE $hashExpr END";
		}

		throw new \RuntimeException(
			"Column '$colName' is in a PRIMARY/UNIQUE index with max length $effectiveMaxLen and table '$table' has no usable primary key; a truncated hash is not guaranteed unique and a full 64-char hash does not fit. Add '@anon:off' or widen the column."
		);
	}


	private function buildPkExpression(array $pkColumns, string $driver): string
	{
		if (count($pkColumns) === 1) {
			$pk = Adminer\idf_escape($pkColumns[0]);
			return $driver === 'pgsql' ? "{$pk}::text" : "CAST($pk AS CHAR)";
		}
		$parts = array_map(
			static fn(string $c): string => $driver === 'pgsql' ? Adminer\idf_escape($c) . '::text' : Adminer\idf_escape($c),
			$pkColumns
		);
		return "CONCAT_WS('_', " . implode(', ', $parts) . ')';
	}


	private function estimateMaxPkLength(array $pkColumns, array $fields): ?int
	{
		$total = 0;
		foreach ($pkColumns as $pkCol) {
			$f = $fields[$pkCol] ?? [];
			$type = strtolower((string) ($f['type'] ?? ''));
			$unsigned = !empty($f['unsigned']);

			if ($type === 'tinyint') {
				$len = $unsigned ? 3 : 4;
			} elseif ($type === 'smallint' || $type === 'int2' || $type === 'smallserial') {
				$len = $unsigned ? 5 : 6;
			} elseif ($type === 'mediumint') {
				$len = 8;
			} elseif ($type === 'int' || $type === 'integer' || $type === 'int4' || $type === 'serial') {
				$len = $unsigned ? 10 : 11;
			} elseif ($type === 'bigint' || $type === 'int8' || $type === 'bigserial') {
				$len = 20;
			} else {
				$len = $this->getStringMaxLength($f);
				if ($len === null) {
					return null;
				}
			}
			$total += $len;
		}
		return $total + max(0, count($pkColumns) - 1);
	}


	private function pkFitsInLength(
		string $table,
		array $pkColumns,
		array $fields,
		string $pkExpr,
		int $budget,
		?int &$cachedActualMaxPkLen,
		bool &$actualMaxPkLenQueried
	): bool {
		if ($budget < 1) {
			return false;
		}
		$staticMax = $this->estimateMaxPkLength($pkColumns, $fields);
		if ($staticMax !== null && $staticMax <= $budget) {
			return true;
		}
		if (!$actualMaxPkLenQueried) {
			$actualMaxPkLenQueried = true;
			$val = Adminer\get_val('SELECT MAX(CHAR_LENGTH(' . $pkExpr . ')) FROM ' . Adminer\table($table));
			if ($val === false) {
				$cachedActualMaxPkLen = null;
			} elseif ($val === null) {
				$cachedActualMaxPkLen = 0;
			} else {
				$cachedActualMaxPkLen = (int) $val;
			}
		}
		return $cachedActualMaxPkLen !== null && $cachedActualMaxPkLen <= $budget;
	}


	private function isNumericField(array $field): bool
	{
		if (preg_match('~\[~', (string) ($field['full_type'] ?? ''))) {
			return false;
		}
		$type = strtolower((string) ($field['type'] ?? ''));
		return (bool) (preg_match('~' . Adminer\number_type() . '~i', $type)
			|| preg_match('~^(serial|bigserial|smallserial)$~', $type));
	}


	private function isStringField(array $field): bool
	{
		if (preg_match('~\[~', (string) ($field['full_type'] ?? ''))) {
			return false;
		}
		$type = strtolower((string) ($field['type'] ?? ''));
		return (bool) preg_match('~char|text~i', $type);
	}


	private function getEffectiveMaxLength(array $field, ?int $uniquePrefixLen): ?int
	{
		$maxLen = $this->getStringMaxLength($field);
		if ($uniquePrefixLen === null) {
			return $maxLen;
		}
		return $maxLen === null ? $uniquePrefixLen : min($maxLen, $uniquePrefixLen);
	}


	private function buildNullExpression(array $field, string $driver): string
	{
		if (!empty($field['null'])) {
			return 'NULL';
		}

		$type = strtolower((string) ($field['type'] ?? ''));

		if (preg_match('~^bool~', $type)) {
			return $driver === 'pgsql' ? 'FALSE' : '0';
		}
		if (preg_match('~' . Adminer\number_type() . '~i', $type) || preg_match('~^(bit|year|serial|bigserial|smallserial)$~', $type)) {
			return '0';
		}
		if ($type === 'date') {
			return "'1970-01-01'";
		}
		if (preg_match('~^(datetime|timestamp)~', $type)) {
			return "'1970-01-01 00:00:00'";
		}
		if (preg_match('~^time~', $type)) {
			return "'00:00:00'";
		}
		if ($type === 'json' || $type === 'jsonb') {
			if ($driver === 'pgsql') {
				return "'{}'::{$type}";
			}
			return (Adminer\connection()->flavor ?? '') === 'maria' ? "'{}'" : "CAST('{}' AS JSON)";
		}

		return "''";
	}


	private function buildHashRawExpression(string $escapedCol, string $qSalt, string $driver): string
	{
		if ($driver === 'pgsql') {
			return "ENCODE(SHA256(CONVERT_TO($qSalt || {$escapedCol}::text, 'UTF8')), 'hex')";
		}
		return "SHA2(CONCAT($qSalt, $escapedCol), 256)";
	}


	private function buildIdentifierExpression(
		string $escapedCol,
		string $qSalt,
		array $pkColumns,
		string $driver,
		int $hashLen
	): string {
		if ($pkColumns) {
			if (count($pkColumns) === 1) {
				$pk = Adminer\idf_escape($pkColumns[0]);
				return $driver === 'pgsql' ? "{$pk}::text" : $pk;
			}
			$parts = array_map(
				static fn(string $c): string => $driver === 'pgsql' ? Adminer\idf_escape($c) . '::text' : Adminer\idf_escape($c),
				$pkColumns
			);
			return "CONCAT_WS('_', " . implode(', ', $parts) . ')';
		}

		$hashExpr = $this->buildHashRawExpression($escapedCol, $qSalt, $driver);
		return "SUBSTRING($hashExpr, 1, $hashLen)";
	}


	private function getStringMaxLength(array $field): ?int
	{
		$type = strtolower((string) ($field['type'] ?? ''));
		if (!preg_match('~char|text|binary~', $type)) {
			return null;
		}
		$length = (string) ($field['length'] ?? '');
		if (preg_match('/^\d+$/', $length) && (int) $length > 0) {
			return (int) $length;
		}
		return null;
	}
}
