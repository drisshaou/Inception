<?php
/** Adminer - Compact database management
* @link https://www.adminer.org/
* @author Jakub Vrana, https://www.vrana.cz/
* @copyright 2007 Jakub Vrana
* @license https://www.apache.org/licenses/LICENSE-2.0 Apache License, Version 2.0
* @license https://www.gnu.org/licenses/gpl-2.0.html GNU General Public License, version 2 (one or other)
* @version 5.4.1-dev
*/
// this is matched by compile.php

namespace Adminer;

?>
<?php
?>
<?php
const VERSION = "5.4.1-dev";

?>
<?php
error_reporting(24575); // all but E_DEPRECATED (overriding mysqli methods without types is deprecated)
set_error_handler(function ($errno, $errstr) {
	// "Undefined array key" mutes $_GET["q"] if there's no ?q=
	// "Undefined offset" and "Undefined index" are older messages for the same thing
	return !!preg_match('~^Undefined (array key|offset|index)~', $errstr);
}, E_WARNING | E_NOTICE); // warning since PHP 8.0

// this is matched by compile.php


// disable filter.default
$filter = !preg_match('~^(unsafe_raw)?$~', ini_get("filter.default"));
if ($filter || ini_get("filter.default_flags")) {
	foreach (array('_GET', '_POST', '_COOKIE', '_SERVER') as $val) {
		$unsafe = filter_input_array(constant("INPUT$val"), FILTER_UNSAFE_RAW);
		if ($unsafe) {
			$$val = $unsafe;
		}
	}
}

if (function_exists("mb_internal_encoding")) {
	mb_internal_encoding("8bit");
}

?>
<?php
// This file is used both in Adminer and Adminer Editor.

/** Get database connection
* @param ?Db $connection2 custom connection to use instead of the default
* @return Db
*/
function connection(?Db $connection2 = null) {
	// can be used in customization, Db::$instance is minified
	return ($connection2 ?: Db::$instance);
}

/** Get Adminer object
* @return Adminer|Plugins
*/
function adminer() {
	return Adminer::$instance;
}

/** Get Driver object */
function driver(): Driver {
	return Driver::$instance;
}

/** Connect to the database */
function connect(): ?Db {
	$credentials = adminer()->credentials();
	$return = Driver::connect($credentials[0], $credentials[1], $credentials[2]);
	return (is_object($return) ? $return : null);
}

/** Unescape database identifier
* @param string $idf text inside ``
*/
function idf_unescape(string $idf): string {
	if (!preg_match('~^[`\'"[]~', $idf)) {
		return $idf;
	}
	$last = substr($idf, -1);
	return str_replace($last . $last, $last, substr($idf, 1, -1));
}

/** Shortcut for connection()->quote($string) */
function q(string $string): string {
	return connection()->quote($string);
}

/** Escape string to use inside '' */
function escape_string(string $val): string {
	return substr(q($val), 1, -1);
}

/** Get a possibly missing item from a possibly missing array
* idx($row, $key) is better than $row[$key] ?? null because PHP will report error for undefined $row
* @param ?mixed[] $array
* @param array-key $key
* @param mixed $default
* @return mixed
*/
function idx(?array $array, $key, $default = null) {
	return ($array && array_key_exists($key, $array) ? $array[$key] : $default);
}

/** Remove non-digits from a string; used instead of intval() to not corrupt big numbers
* @return numeric-string
*/
function number(string $val): string {
	return preg_replace('~[^0-9]+~', '', $val);
}

/** Get regular expression to match numeric types */
function number_type(): string {
	return '((?<!o)int(?!er)|numeric|real|float|double|decimal|money)'; // not point, not interval
}

/** Disable magic_quotes_gpc
* @param list<array> $process e.g. [&$_GET, &$_POST, &$_COOKIE]
* @param bool $filter whether to leave values as is
* @return void modified in place
*/
function remove_slashes(array $process, bool $filter = false): void {
	if (function_exists("get_magic_quotes_gpc") && get_magic_quotes_gpc()) {
		while (list($key, $val) = each($process)) {
			foreach ($val as $k => $v) {
				unset($process[$key][$k]);
				if (is_array($v)) {
					$process[$key][stripslashes($k)] = $v;
					$process[] = &$process[$key][stripslashes($k)];
				} else {
					$process[$key][stripslashes($k)] = ($filter ? $v : stripslashes($v));
				}
			}
		}
	}
}

/** Escape or unescape string to use inside form [] */
function bracket_escape(string $idf, bool $back = false): string {
	// escape brackets inside name="x[]"
	static $trans = array(':' => ':1', ']' => ':2', '[' => ':3', '"' => ':4');
	return strtr($idf, ($back ? array_flip($trans) : $trans));
}

/** Check if connection has at least the given version
* @param string|float $version required version
* @param string|float $maria_db required MariaDB version
*/
function min_version($version, $maria_db = "", ?Db $connection2 = null): bool {
	$connection2 = connection($connection2);
	$server_info = $connection2->server_info;
	if ($maria_db && preg_match('~([\d.]+)-MariaDB~', $server_info, $match)) {
		$server_info = $match[1];
		$version = $maria_db;
	}
	return $version && version_compare($server_info, $version) >= 0;
}

/** Get connection charset */
function charset(Db $connection): string {
	return (min_version("5.5.3", 0, $connection) ? "utf8mb4" : "utf8"); // SHOW CHARSET would require an extra query
}

/** Get INI boolean value */
function ini_bool(string $ini): bool {
	$val = ini_get($ini);
	return (preg_match('~^(on|true|yes)$~i', $val) || (int) $val); // boolean values set by php_value are strings
}

/** Check if SID is necessary */
function sid(): bool {
	static $return;
	if ($return === null) { // restart_session() defines SID
		$return = (SID && !($_COOKIE && ini_bool("session.use_cookies"))); // $_COOKIE - don't pass SID with permanent login
	}
	return $return;
}

/** Set password to session */
function set_password(string $vendor, ?string $server, string $username, ?string $password): void {
	$_SESSION["pwds"][$vendor][$server][$username] = ($_COOKIE["adminer_key"] && is_string($password)
		? array(encrypt_string($password, $_COOKIE["adminer_key"]))
		: $password
	);
}

/** Get password from session
* @return string|false|null null for missing password, false for expired password
*/
function get_password() {
	$return = get_session("pwds");
	if (is_array($return)) {
		$return = ($_COOKIE["adminer_key"]
			? decrypt_string($return[0], $_COOKIE["adminer_key"])
			: false
		);
	}
	return $return;
}

/** Get single value from database
* @return string|false false if error
*/
function get_val(string $query, int $field = 0, ?Db $conn = null) {
	$conn = connection($conn);
	$result = $conn->query($query);
	if (!is_object($result)) {
		return false;
	}
	$row = $result->fetch_row();
	return ($row ? $row[$field] : false);
}

/** Get list of values from database
* @param array-key $column
* @return list<string>
*/
function get_vals(string $query, $column = 0): array {
	$return = array();
	$result = connection()->query($query);
	if (is_object($result)) {
		while ($row = $result->fetch_row()) {
			$return[] = $row[$column];
		}
	}
	return $return;
}

/** Get keys from first column and values from second
* @return string[]
*/
function get_key_vals(string $query, ?Db $connection2 = null, bool $set_keys = true): array {
	$connection2 = connection($connection2);
	$return = array();
	$result = $connection2->query($query);
	if (is_object($result)) {
		while ($row = $result->fetch_row()) {
			if ($set_keys) {
				$return[$row[0]] = $row[1];
			} else {
				$return[] = $row[0];
			}
		}
	}
	return $return;
}

/** Get all rows of result
* @return list<string[]> of associative arrays
*/
function get_rows(string $query, ?Db $connection2 = null, string $error = "<p class='error'>"): array {
	$conn = connection($connection2);
	$return = array();
	$result = $conn->query($query);
	if (is_object($result)) { // can return true
		while ($row = $result->fetch_assoc()) {
			$return[] = $row;
		}
	} elseif (!$result && !$connection2 && $error && (defined('Adminer\PAGE_HEADER') || $error == "-- ")) {
		echo $error . error() . "\n";
	}
	return $return;
}

/** Find unique identifier of a row
* @param string[] $row
* @param Index[] $indexes
* @return string[]|void null if there is no unique identifier
*/
function unique_array(?array $row, array $indexes) {
	foreach ($indexes as $index) {
		if (preg_match("~PRIMARY|UNIQUE~", $index["type"])) {
			$return = array();
			foreach ($index["columns"] as $key) {
				if (!isset($row[$key])) { // NULL is ambiguous
					continue 2;
				}
				$return[$key] = $row[$key];
			}
			return $return;
		}
	}
}

/** Escape column key used in where() */
function escape_key(string $key): string {
	if (preg_match('(^([\w(]+)(' . str_replace("_", ".*", preg_quote(idf_escape("_"))) . ')([ \w)]+)$)', $key, $match)) { //! columns looking like functions
		return $match[1] . idf_escape(idf_unescape($match[2])) . $match[3]; //! SQL injection
	}
	return idf_escape($key);
}

/** Create SQL condition from parsed query string
* @param array{where:string[], null:list<string>} $where parsed query string
* @param Field[] $fields
*/
function where(array $where, array $fields = array()): string {
	$return = array();
	foreach ((array) $where["where"] as $key => $val) {
		$key = bracket_escape($key, true); // true - back
		$column = escape_key($key);
		$field = idx($fields, $key, array());
		$field_type = $field["type"];
		$return[] = $column
			. (JUSH == "sql" && $field_type == "json" ? " = CAST(" . q($val) . " AS JSON)"
				: (JUSH == "pgsql" && preg_match('~^json~', $field_type) ? "::jsonb = " . q($val) . "::jsonb"
				: (JUSH == "sql" && is_numeric($val) && preg_match('~\.~', $val) ? " LIKE " . q($val) // LIKE because of floats but slow with ints
				: (JUSH == "mssql" && strpos($field_type, "datetime") === false ? " LIKE " . q(preg_replace('~[_%[]~', '[\0]', $val)) // LIKE because of text but it does not work with datetime
				: " = " . unconvert_field($field, q($val))))))
		; //! enum and set
		if (JUSH == "sql" && preg_match('~char|text~', $field_type) && preg_match("~[^ -@]~", $val)) { // not just [a-z] to catch non-ASCII characters
			$return[] = "$column = " . q($val) . " COLLATE " . charset(connection()) . "_bin";
		}
	}
	foreach ((array) $where["null"] as $key) {
		$return[] = escape_key($key) . " IS NULL";
	}
	return implode(" AND ", $return);
}

/** Create SQL condition from query string
* @param Field[] $fields
*/
function where_check(string $val, array $fields = array()): string {
	parse_str($val, $check);
	remove_slashes(array(&$check));
	return where($check, $fields);
}

/** Create query string where condition from value
* @param int $i condition order
* @param string $column column identifier
*/
function where_link(int $i, string $column, ?string $value, string $operator = "="): string {
	return "&where%5B$i%5D%5Bcol%5D=" . urlencode($column) . "&where%5B$i%5D%5Bop%5D=" . urlencode(($value !== null ? $operator : "IS NULL")) . "&where%5B$i%5D%5Bval%5D=" . urlencode($value);
}

/** Get select clause for convertible fields
* @param mixed[] $columns only keys are used
* @param Field[] $fields
* @param list<string> $select
*/
function convert_fields(array $columns, array $fields, array $select = array()): string {
	$return = "";
	foreach ($columns as $key => $val) {
		if ($select && !in_array(idf_escape($key), $select)) {
			continue;
		}
		$as = convert_field($fields[$key]);
		if ($as) {
			$return .= ", $as AS " . idf_escape($key);
		}
	}
	return $return;
}

/** Set cookie valid on current path
* @param int $lifetime number of seconds, 0 for session cookie, 2592000 - 30 days
*/
function cookie(string $name, ?string $value, int $lifetime = 2592000): void {
	header(
		"Set-Cookie: $name=" . urlencode($value)
			. ($lifetime ? "; expires=" . gmdate("D, d M Y H:i:s", time() + $lifetime) . " GMT" : "")
			. "; path=" . preg_replace('~\?.*~', '', $_SERVER["REQUEST_URI"])
			. (HTTPS ? "; secure" : "")
			. "; HttpOnly; SameSite=lax",
		false
	);
}

/** Get settings stored in a cookie
* @return mixed[]
*/
function get_settings(string $cookie): array {
	parse_str($_COOKIE[$cookie], $settings);
	return $settings;
}

/** Get setting stored in a cookie
* @param mixed $default
* @return mixed
*/
function get_setting(string $key, string $cookie = "adminer_settings", $default = null) {
	return idx(get_settings($cookie), $key, $default);
}

/** Store settings to a cookie
* @param mixed[] $settings
*/
function save_settings(array $settings, string $cookie = "adminer_settings"): void {
	$value = http_build_query($settings + get_settings($cookie));
	cookie($cookie, $value);
	$_COOKIE[$cookie] = $value;
}

/** Restart stopped session */
function restart_session(): void {
	if (!ini_bool("session.use_cookies") && (!function_exists('session_status') || session_status() == 1)) { // 1 - PHP_SESSION_NONE, session_status() available since PHP 5.4
		session_start();
	}
}

/** Stop session if possible */
function stop_session(bool $force = false): void {
	$use_cookies = ini_bool("session.use_cookies");
	if (!$use_cookies || $force) {
		session_write_close(); // improves concurrency if a user opens several pages at once, may be restarted later
		if ($use_cookies && @ini_set("session.use_cookies", '0') === false) { // @ - may be disabled
			session_start();
		}
	}
}

/** Get session variable for current server
* @return mixed
*/
function &get_session(string $key) {
	return $_SESSION[$key][DRIVER][SERVER][$_GET["username"]];
}

/** Set session variable for current server
* @param mixed $val
* @return mixed
*/
function set_session(string $key, $val) {
	$_SESSION[$key][DRIVER][SERVER][$_GET["username"]] = $val; // used also in auth.inc.php
}

/** Get authenticated URL */
function auth_url(string $vendor, ?string $server, string $username, ?string $db = null): string {
	$uri = remove_from_uri(implode("|", array_keys(SqlDriver::$drivers))
		. "|username|ext|"
		. ($db !== null ? "db|" : "")
		. ($vendor == 'mssql' || $vendor == 'pgsql' ? "" : "ns|") // we don't have access to support() here
		. session_name())
	;
	preg_match('~([^?]*)\??(.*)~', $uri, $match);
	return "$match[1]?"
		. (sid() ? SID . "&" : "")
		. ($vendor != "server" || $server != "" ? urlencode($vendor) . "=" . urlencode($server) . "&" : "")
		. ($_GET["ext"] ? "ext=" . urlencode($_GET["ext"]) . "&" : "")
		. "username=" . urlencode($username)
		. ($db != "" ? "&db=" . urlencode($db) : "")
		. ($match[2] ? "&$match[2]" : "")
	;
}

/** Find whether it is an AJAX request */
function is_ajax(): bool {
	return ($_SERVER["HTTP_X_REQUESTED_WITH"] == "XMLHttpRequest");
}

/** Send Location header and exit
* @param ?string $location null to only set a message
*/
function redirect(?string $location, ?string $message = null): void {
	if ($message !== null) {
		restart_session();
		$_SESSION["messages"][preg_replace('~^[^?]*~', '', ($location !== null ? $location : $_SERVER["REQUEST_URI"]))][] = $message;
	}
	if ($location !== null) {
		if ($location == "") {
			$location = ".";
		}
		header("Location: $location");
		exit;
	}
}

/** Execute query and redirect if successful
* @param bool $redirect
*/
function query_redirect(string $query, ?string $location, string $message, $redirect = true, bool $execute = true, bool $failed = false, string $time = ""): bool {
	if ($execute) {
		$start = microtime(true);
		$failed = !connection()->query($query);
		$time = format_time($start);
	}
	$sql = ($query ? adminer()->messageQuery($query, $time, $failed) : "");
	if ($failed) {
		adminer()->error .= error() . $sql . script("messagesPrint();") . "<br>";
		return false;
	}
	if ($redirect) {
		redirect($location, $message . $sql);
	}
	return true;
}

class Queries {
	/** @var string[] */ static array $queries = array();
	static float $start = 0;
}

/** Execute and remember query
* @param string $query end with ';' to use DELIMITER
* @return Result|bool
*/
function queries(string $query) {
	if (!Queries::$start) {
		Queries::$start = microtime(true);
	}
	Queries::$queries[] = (preg_match('~;$~', $query) ? "DELIMITER ;;\n$query;\nDELIMITER " : $query) . ";";
	return connection()->query($query);
}

/** Apply command to all array items
* @param list<string> $tables
* @param callable(string):string $escape
*/
function apply_queries(string $query, array $tables, $escape = 'Adminer\table'): bool {
	foreach ($tables as $table) {
		if (!queries("$query " . $escape($table))) {
			return false;
		}
	}
	return true;
}

/** Redirect by remembered queries
* @param bool $redirect
*/
function queries_redirect(?string $location, string $message, $redirect): bool {
	$queries = implode("\n", Queries::$queries);
	$time = format_time(Queries::$start);
	return query_redirect($queries, $location, $message, $redirect, false, !$redirect, $time);
}

/** Format elapsed time
* @param float $start output of microtime(true)
* @return string HTML code
*/
function format_time(float $start): string {
	return lang(0, max(0, microtime(true) - $start));
}

/** Get relative REQUEST_URI */
function relative_uri(): string {
	return str_replace(":", "%3a", preg_replace('~^[^?]*/([^?]*)~', '\1', $_SERVER["REQUEST_URI"]));
}

/** Remove parameter from query string */
function remove_from_uri(string $param = ""): string {
	return substr(preg_replace("~(?<=[?&])($param" . (SID ? "" : "|" . session_name()) . ")=[^&]*&~", '', relative_uri() . "&"), 0, -1);
}

/** Get file contents from $_FILES
* @return mixed int for error, string otherwise
*/
function get_file(string $key, bool $decompress = false, string $delimiter = "") {
	$file = $_FILES[$key];
	if (!$file) {
		return null;
	}
	foreach ($file as $key => $val) {
		$file[$key] = (array) $val;
	}
	$return = '';
	foreach ($file["error"] as $key => $error) {
		if ($error) {
			return $error;
		}
		$name = $file["name"][$key];
		$tmp_name = $file["tmp_name"][$key];
		$content = file_get_contents(
			$decompress && preg_match('~\.gz$~', $name)
			? "compress.zlib://$tmp_name"
			: $tmp_name
		); //! may not be reachable because of open_basedir
		if ($decompress) {
			$start = substr($content, 0, 3);
			if (function_exists("iconv") && preg_match("~^\xFE\xFF|^\xFF\xFE~", $start)) { // not ternary operator to save memory
				$content = iconv("utf-16", "utf-8", $content);
			} elseif ($start == "\xEF\xBB\xBF") { // UTF-8 BOM
				$content = substr($content, 3);
			}
		}
		$return .= $content;
		if ($delimiter) {
			$return .= (preg_match("($delimiter\\s*\$)", $content) ? "" : $delimiter) . "\n\n";
		}
	}
	return $return;
}

/** Determine upload error */
function upload_error(int $error): string {
	$max_size = ($error == UPLOAD_ERR_INI_SIZE ? ini_get("upload_max_filesize") : 0); // post_max_size is checked in index.php
	return ($error ? lang(1) . ($max_size ? " " . lang(2, $max_size) : "") : lang(3));
}

/** Create repeat pattern for preg */
function repeat_pattern(string $pattern, int $length): string {
	// fix for Compilation failed: number too big in {} quantifier
	return str_repeat("$pattern{0,65535}", $length / 65535) . "$pattern{0," . ($length % 65535) . "}"; // can create {0,0} which is OK
}

/** Check whether the string is in UTF-8 */
function is_utf8(?string $val): bool {
	// don't print control chars except \t\r\n
	return (preg_match('~~u', $val) && !preg_match('~[\0-\x8\xB\xC\xE-\x1F]~', $val));
}

/** Format decimal number
* @param float|numeric-string $val
*/
function format_number($val): string {
	return strtr(number_format($val, 0, ".", lang(4)), preg_split('~~u', lang(5), -1, PREG_SPLIT_NO_EMPTY));
}

/** Generate friendly URL */
function friendly_url(string $val): string {
	// used for blobs and export
	return preg_replace('~\W~i', '-', $val);
}

/** Get status of a single table and fall back to name on error
* @return TableStatus one element from table_status()
*/
function table_status1(string $table, bool $fast = false): array {
	$return = table_status($table, $fast);
	return ($return ? reset($return) : array("Name" => $table));
}

/** Find out foreign keys for each column
* @return list<ForeignKey>[] [$col => []]
*/
function column_foreign_keys(string $table): array {
	$return = array();
	foreach (adminer()->foreignKeys($table) as $foreign_key) {
		foreach ($foreign_key["source"] as $val) {
			$return[$val][] = $foreign_key;
		}
	}
	return $return;
}

/** Compute fields() from $_POST edit data; used by Mongo and SimpleDB
* @return Field[] same as fields()
*/
function fields_from_edit(): array {
	$return = array();
	foreach ((array) $_POST["field_keys"] as $key => $val) {
		if ($val != "") {
			$val = bracket_escape($val);
			$_POST["function"][$val] = $_POST["field_funs"][$key];
			$_POST["fields"][$val] = $_POST["field_vals"][$key];
		}
	}
	foreach ((array) $_POST["fields"] as $key => $val) {
		$name = bracket_escape($key, true); // true - back
		$return[$name] = array(
			"field" => $name,
			"privileges" => array("insert" => 1, "update" => 1, "where" => 1, "order" => 1),
			"null" => 1,
			"auto_increment" => ($key == driver()->primary),
		);
	}
	return $return;
}

/** Send headers for export
* @return string extension
*/
function dump_headers(string $identifier, bool $multi_table = false): string {
	$return = adminer()->dumpHeaders($identifier, $multi_table);
	$output = $_POST["output"];
	if ($output != "text") {
		header("Content-Disposition: attachment; filename=" . adminer()->dumpFilename($identifier) . ".$return" . ($output != "file" && preg_match('~^[0-9a-z]+$~', $output) ? ".$output" : ""));
	}
	session_write_close();
	if (!ob_get_level()) {
		ob_start(null, 4096);
	}
	ob_flush();
	flush();
	return $return;
}

/** Print CSV row
* @param string[] $row
*/
function dump_csv(array $row): void {
	foreach ($row as $key => $val) {
		if (preg_match('~["\n,;\t]|^0|\.\d*0$~', $val) || $val === "") {
			$row[$key] = '"' . str_replace('"', '""', $val) . '"';
		}
	}
	echo implode(($_POST["format"] == "csv" ? "," : ($_POST["format"] == "tsv" ? "\t" : ";")), $row) . "\r\n";
}

/** Apply SQL function
* @param string $column escaped column identifier
*/
function apply_sql_function(?string $function, string $column): string {
	return ($function ? ($function == "unixepoch" ? "DATETIME($column, '$function')" : ($function == "count distinct" ? "COUNT(DISTINCT " : strtoupper("$function(")) . "$column)") : $column);
}

/** Get path of the temporary directory */
function get_temp_dir(): string {
	$return = ini_get("upload_tmp_dir"); // session_save_path() may contain other storage path
	if (!$return) {
		if (function_exists('sys_get_temp_dir')) {
			$return = sys_get_temp_dir();
		} else {
			$filename = @tempnam("", ""); // @ - temp directory can be disabled by open_basedir
			if (!$filename) {
				return '';
			}
			$return = dirname($filename);
			unlink($filename);
		}
	}
	return $return;
}

/** Open and exclusively lock a file
* @return resource|void null for error
*/
function file_open_lock(string $filename) {
	if (is_link($filename)) {
		return; // https://cwe.mitre.org/data/definitions/61.html
	}
	$fp = @fopen($filename, "c+"); // @ - may not be writable
	if (!$fp) {
		return;
	}
	@chmod($filename, 0660); // @ - may not be permitted
	if (!flock($fp, LOCK_EX)) {
		fclose($fp);
		return;
	}
	return $fp;
}

/** Write and unlock a file
* @param resource $fp
*/
function file_write_unlock($fp, string $data): void {
	rewind($fp);
	fwrite($fp, $data);
	ftruncate($fp, strlen($data));
	file_unlock($fp);
}

/** Unlock and close a file
* @param resource $fp
*/
function file_unlock($fp): void {
	flock($fp, LOCK_UN);
	fclose($fp);
}

/** Get first element of an array
* @param mixed[] $array
* @return mixed if not found
*/
function first(array $array) {
	// reset(f()) triggers a notice
	return reset($array);
}

/** Read password from file adminer.key in temporary directory or create one
* @return string '' if the file can not be created
*/
function password_file(bool $create): string {
	$filename = get_temp_dir() . "/adminer.key";
	if (!$create && !file_exists($filename)) {
		return '';
	}
	$fp = file_open_lock($filename);
	if (!$fp) {
		return '';
	}
	$return = stream_get_contents($fp);
	if (!$return) {
		$return = rand_string();
		file_write_unlock($fp, $return);
	} else {
		file_unlock($fp);
	}
	return $return;
}

/** Get a random string
* @return string 32 hexadecimal characters
*/
function rand_string(): string {
	return md5(uniqid(strval(mt_rand()), true));
}

/** Format value to use in select
* @param string|string[] $val
* @param Field $field
* @param ?numeric-string $text_length
* @return string HTML
*/
function select_value($val, string $link, array $field, ?string $text_length): string {
	if (is_array($val)) {
		$return = "";
		foreach ($val as $k => $v) {
			$return .= "<tr>"
				. ($val != array_values($val) ? "<th>" . h($k) : "")
				. "<td>" . select_value($v, $link, $field, $text_length)
			;
		}
		return "<table>$return</table>";
	}
	if (!$link) {
		$link = adminer()->selectLink($val, $field);
	}
	if ($link === null) {
		if (is_mail($val)) {
			$link = "mailto:$val";
		}
		if (is_url($val)) {
			$link = $val; // IE 11 and all modern browsers hide referrer
		}
	}
	$return = adminer()->editVal($val, $field);
	if ($return !== null) {
		if (!is_utf8($return)) {
			$return = "\0"; // htmlspecialchars of binary data returns an empty string
		} elseif ($text_length != "" && is_shortable($field)) {
			$return = shorten_utf8($return, max(0, +$text_length)); // usage of LEFT() would reduce traffic but complicate query - expected average speedup: .001 s VS .01 s on local network
		} else {
			$return = h($return);
		}
	}
	return adminer()->selectVal($return, $link, $field, $val);
}

/** Check whether the field type is blob or equivalent
* @param Field $field
*/
function is_blob(array $field): bool {
	return preg_match('~blob|bytea|raw|file~', $field["type"]) && !in_array($field["type"], idx(driver()->structuredTypes(), lang(6), array()));
}

/** Check whether the string is e-mail address */
function is_mail(?string $email): bool {
	$atom = '[-a-z0-9!#$%&\'*+/=?^_`{|}~]'; // characters of local-name
	$domain = '[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])'; // one domain component
	$pattern = "$atom+(\\.$atom+)*@($domain?\\.)+$domain";
	return is_string($email) && preg_match("(^$pattern(,\\s*$pattern)*\$)i", $email);
}

/** Check whether the string is URL address */
function is_url(?string $string): bool {
	$domain = '[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])'; // one domain component //! IDN
	return preg_match("~^(https?)://($domain?\\.)+$domain(:\\d+)?(/.*)?(\\?.*)?(#.*)?\$~i", $string); //! restrict path, query and fragment characters
}

/** Check if field should be shortened
* @param Field $field
*/
function is_shortable(array $field): bool {
	return preg_match('~char|text|json|lob|geometry|point|linestring|polygon|string|bytea|hstore~', $field["type"]);
}

/** Split server into host and (port or socket)
* @return array{0: string, 1: string}
*/
function host_port(string $server) {
	return (preg_match('~^(\[(.+)]|([^:]+)):([^:]+)$~', $server, $match) // [a:b] - IPv6
		? array($match[2] . $match[3], $match[4])
		: array($server, '')
	);
}

/** Get query to compute number of found rows
* @param list<string> $where
* @param list<string> $group
*/
function count_rows(string $table, array $where, bool $is_group, array $group): string {
	$query = " FROM " . table($table) . ($where ? " WHERE " . implode(" AND ", $where) : "");
	return ($is_group && (JUSH == "sql" || count($group) == 1)
		? "SELECT COUNT(DISTINCT " . implode(", ", $group) . ")$query"
		: "SELECT COUNT(*)" . ($is_group ? " FROM (SELECT 1$query GROUP BY " . implode(", ", $group) . ") x" : $query)
	);
}

/** Run query which can be killed by AJAX call after timing out
* @return string[]
*/
function slow_query(string $query): array {
	$db = adminer()->database();
	$timeout = adminer()->queryTimeout();
	$slow_query = driver()->slowQuery($query, $timeout);
	$connection2 = null;
	if (!$slow_query && support("kill")) {
		$connection2 = connect();
		if ($connection2 && ($db == "" || $connection2->select_db($db))) {
			$kill = get_val(connection_id(), 0, $connection2); // MySQL and MySQLi can use thread_id but it's not in PDO_MySQL
			echo script("const timeout = setTimeout(() => { ajax('" . js_escape(ME) . "script=kill', function () {}, 'kill=$kill&token=" . get_token() . "'); }, 1000 * $timeout);");
		}
	}
	ob_flush();
	flush();
	$return = @get_key_vals(($slow_query ?: $query), $connection2, false); // @ - may be killed
	if ($connection2) {
		echo script("clearTimeout(timeout);");
		ob_flush();
		flush();
	}
	return $return;
}

/** Generate BREACH resistant CSRF token */
function get_token(): string {
	$rand = rand(1, 1e6);
	return ($rand ^ $_SESSION["token"]) . ":$rand";
}

/** Verify if supplied CSRF token is valid */
function verify_token(): bool {
	list($token, $rand) = explode(":", $_POST["token"]);
	return ($rand ^ $_SESSION["token"]) == $token;
}

// used in compiled version
function lzw_decompress(string $binary): string {
	// convert binary string to codes
	$dictionary_count = 256;
	$bits = 8; // ceil(log($dictionary_count, 2))
	$codes = array();
	$rest = 0;
	$rest_length = 0;
	for ($i=0; $i < strlen($binary); $i++) {
		$rest = ($rest << 8) + ord($binary[$i]);
		$rest_length += 8;
		if ($rest_length >= $bits) {
			$rest_length -= $bits;
			$codes[] = $rest >> $rest_length;
			$rest &= (1 << $rest_length) - 1;
			$dictionary_count++;
			if ($dictionary_count >> $bits) {
				$bits++;
			}
		}
	}
	// decompression
	/** @var list<?string> */
	$dictionary = range("\0", "\xFF");
	$return = "";
	$word = "";
	foreach ($codes as $i => $code) {
		$element = $dictionary[$code];
		if (!isset($element)) {
			$element = $word . $word[0];
		}
		$return .= $element;
		if ($i) {
			$dictionary[] = $word . $element[0];
		}
		$word = $element;
	}
	return $return;
}

?>
<?php
/** Return <script> element */
function script(string $source, string $trailing = "\n"): string {
	return "<script" . nonce() . ">$source</script>$trailing";
}

/** Return <script src> element */
function script_src(string $url, bool $defer = false): string {
	return "<script src='" . h($url) . "'" . nonce() . ($defer ? " defer" : "") . "></script>\n";
}

/** Get a nonce="" attribute with CSP nonce */
function nonce(): string {
	return ' nonce="' . get_nonce() . '"';
}

/** Get <input type="hidden">
* @param string|int $value
* @return string HTML
*/
function input_hidden(string $name, $value = ""): string {
	return "<input type='hidden' name='" . h($name) . "' value='" . h($value) . "'>\n";
}

/** Get CSRF <input type="hidden" name="token">
* @return string HTML
*/
function input_token(): string {
	return input_hidden("token", get_token());
}

/** Get a target="_blank" attribute */
function target_blank(): string {
	return ' target="_blank" rel="noreferrer noopener"';
}

/** Escape for HTML */
function h(?string $string): string {
	return str_replace("\0", "&#0;", htmlspecialchars($string, ENT_QUOTES, 'utf-8'));
}

/** Convert \n to <br> */
function nl_br(string $string): string {
	return str_replace("\n", "<br>", $string); // nl2br() uses XHTML before PHP 5.3
}

/** Generate HTML checkbox
* @param string|int $value
*/
function checkbox(string $name, $value, ?bool $checked, string $label = "", string $onclick = "", string $class = "", string $labelled_by = ""): string {
	$return = "<input type='checkbox' name='$name' value='" . h($value) . "'"
		. ($checked ? " checked" : "")
		. ($labelled_by ? " aria-labelledby='$labelled_by'" : "")
		. ">"
		. ($onclick ? script("qsl('input').onclick = function () { $onclick };", "") : "")
	;
	return ($label != "" || $class ? "<label" . ($class ? " class='$class'" : "") . ">$return" . h($label) . "</label>" : $return);
}

/** Generate list of HTML options
* @param string[]|string[][] $options array of strings or arrays (creates optgroup)
* @param mixed $selected
* @param bool $use_keys always use array keys for value="", otherwise only string keys are used
*/
function optionlist($options, $selected = null, bool $use_keys = false): string {
	$return = "";
	foreach ($options as $k => $v) {
		$opts = array($k => $v);
		if (is_array($v)) {
			$return .= '<optgroup label="' . h($k) . '">';
			$opts = $v;
		}
		foreach ($opts as $key => $val) {
			$return .= '<option'
				. ($use_keys || is_string($key) ? ' value="' . h($key) . '"' : '')
				. ($selected !== null && ($use_keys || is_string($key) ? (string) $key : $val) === $selected ? ' selected' : '')
				. '>' . h($val)
			;
		}
		if (is_array($v)) {
			$return .= '</optgroup>';
		}
	}
	return $return;
}

/** Generate HTML <select>
* @param string[] $options
*/
function html_select(string $name, array $options, ?string $value = "", string $onchange = "", string $labelled_by = ""): string {
	static $label = 0;
	$label_option = "";
	if (!$labelled_by && substr($options[""], 0, 1) == "(") {
		$label++;
		$labelled_by = "label-$label";
		$label_option = "<option value='' id='$labelled_by'>" . h($options[""]);
		unset($options[""]);
	}
	return "<select name='" . h($name) . "'"
		. ($labelled_by ? " aria-labelledby='$labelled_by'" : "")
		. ">" . $label_option . optionlist($options, $value) . "</select>"
		. ($onchange ? script("qsl('select').onchange = function () { $onchange };", "") : "")
	;
}

/** Generate HTML radio list
* @param string[] $options
*/
function html_radios(string $name, array $options, ?string $value = "", string $separator = ""): string {
	$return = "";
	foreach ($options as $key => $val) {
		$return .= "<label><input type='radio' name='" . h($name) . "' value='" . h($key) . "'" . ($key == $value ? " checked" : "") . ">" . h($val) . "</label>$separator";
	}
	return $return;
}

/** Get onclick confirmation */
function confirm(string $message = "", string $selector = "qsl('input')"): string {
	return script("$selector.onclick = () => confirm('" . ($message ? js_escape($message) : lang(7)) . "');", "");
}

/** Print header for hidden fieldset (close by </div></fieldset>)
* @param bool $visible
*/
function print_fieldset(string $id, string $legend, $visible = false): void {
	echo "<fieldset><legend>";
	echo "<a href='#fieldset-$id'>$legend</a>";
	echo script("qsl('a').onclick = partial(toggle, 'fieldset-$id');", "");
	echo "</legend>";
	echo "<div id='fieldset-$id'" . ($visible ? "" : " class='hidden'") . ">\n";
}

/** Return class='active' if $bold is true */
function bold(bool $bold, string $class = ""): string {
	return ($bold ? " class='active $class'" : ($class ? " class='$class'" : ""));
}

/** Escape string for JavaScript apostrophes */
function js_escape(string $string): string {
	return addcslashes($string, "\r\n'\\/"); // slash for <script>
}

/** Generate page number for pagination */
function pagination(int $page, ?int $current): string {
	return " " . ($page == $current
		? $page + 1
		: '<a href="' . h(remove_from_uri("page") . ($page ? "&page=$page" . ($_GET["next"] ? "&next=" . urlencode($_GET["next"]) : "") : "")) . '">' . ($page + 1) . "</a>"
	);
}

/** Print hidden fields
* @param mixed[] $process
* @param list<string> $ignore
*/
function hidden_fields(array $process, array $ignore = array(), string $prefix = ''): bool {
	$return = false;
	foreach ($process as $key => $val) {
		if (!in_array($key, $ignore)) {
			if (is_array($val)) {
				hidden_fields($val, array(), $key);
			} else {
				$return = true;
				echo input_hidden(($prefix ? $prefix . "[$key]" : $key), $val);
			}
		}
	}
	return $return;
}

/** Print hidden fields for GET forms */
function hidden_fields_get(): void {
	echo (sid() ? input_hidden(session_name(), session_id()) : '');
	echo (SERVER !== null ? input_hidden(DRIVER, SERVER) : "");
	echo input_hidden("username", $_GET["username"]);
}

/** Print enum or set input field
* @param 'radio'|'checkbox' $type
* @param Field $field
* @param string|string[]|false|null $value false means original value
*/
function enum_input(string $type, string $attrs, array $field, $value, string $empty = ""): string {
	preg_match_all("~'((?:[^']|'')*)'~", $field["length"], $matches);
	$prefix = ($field["type"] == "enum" ? "val-" : "");
	$checked = (is_array($value) ? in_array("null", $value) : $value === null);
	$return = ($field["null"] && $prefix ? "<label><input type='$type'$attrs value='null'" . ($checked ? " checked" : "") . "><i>$empty</i></label>" : "");
	foreach ($matches[1] as $val) {
		$val = stripcslashes(str_replace("''", "'", $val));
		$checked = (is_array($value) ? in_array($prefix . $val, $value) : $value === $val);
		$return .= " <label><input type='$type'$attrs value='" . h($prefix . $val) . "'" . ($checked ? ' checked' : '') . '>' . h(adminer()->editVal($val, $field)) . '</label>';
	}
	return $return;
}

/** Print edit input field
* @param Field|RoutineField $field
* @param mixed $value
*/
function input(array $field, $value, ?string $function, ?bool $autofocus = false): void {
	$name = h(bracket_escape($field["field"]));
	echo "<td class='function'>";
	if (is_array($value) && !$function) {
		$value = json_encode($value, 128 | 64 | 256); // 128 - JSON_PRETTY_PRINT, 64 - JSON_UNESCAPED_SLASHES, 256 - JSON_UNESCAPED_UNICODE available since PHP 5.4
		$function = "json";
	}
	$reset = (JUSH == "mssql" && $field["auto_increment"]);
	if ($reset && !$_POST["save"]) {
		$function = null;
	}
	$functions = (isset($_GET["select"]) || $reset ? array("orig" => lang(8)) : array()) + adminer()->editFunctions($field);
	$enums = driver()->enumLength($field);
	if ($enums) {
		$field["type"] = "enum";
		$field["length"] = $enums;
	}
	$disabled = stripos($field["default"], "GENERATED ALWAYS AS ") === 0 ? " disabled=''" : "";
	$attrs = " name='fields[$name]" . ($field["type"] == "enum" || $field["type"] == "set" ? "[]" : "") . "'$disabled" . ($autofocus ? " autofocus" : "");
	echo driver()->unconvertFunction($field) . " ";
	$table = $_GET["edit"] ?: $_GET["select"];
	if ($field["type"] == "enum") {
		echo h($functions[""]) . "<td>" . adminer()->editInput($table, $field, $attrs, $value);
	} else {
		$has_function = (in_array($function, $functions) || isset($functions[$function]));
		echo (count($functions) > 1
			? "<select name='function[$name]'$disabled>" . optionlist($functions, $function === null || $has_function ? $function : "") . "</select>"
				. on_help("event.target.value.replace(/^SQL\$/, '')", 1)
				. script("qsl('select').onchange = functionChange;", "")
			: h(reset($functions))
		) . '<td>';
		$input = adminer()->editInput($table, $field, $attrs, $value); // usage in call is without a table
		if ($input != "") {
			echo $input;
		} elseif (preg_match('~bool~', $field["type"])) {
			echo "<input type='hidden'$attrs value='0'>"
				. "<input type='checkbox'" . (preg_match('~^(1|t|true|y|yes|on)$~i', $value) ? " checked='checked'" : "") . "$attrs value='1'>";
		} elseif ($field["type"] == "set") {
			echo enum_input("checkbox", $attrs, $field, (is_string($value) ? explode(",", $value) : $value));
		} elseif (is_blob($field) && ini_bool("file_uploads")) {
			echo "<input type='file' name='fields-$name'>";
		} elseif ($function == "json" || preg_match('~^jsonb?$~', $field["type"])) {
			echo "<textarea$attrs cols='50' rows='12' class='jush-js'>" . h($value) . '</textarea>';
		} elseif (($text = preg_match('~text|lob|memo~i', $field["type"])) || preg_match("~\n~", $value)) {
			if ($text && JUSH != "sqlite") {
				$attrs .= " cols='50' rows='12'";
			} else {
				$rows = min(12, substr_count($value, "\n") + 1);
				$attrs .= " cols='30' rows='$rows'";
			}
			echo "<textarea$attrs>" . h($value) . '</textarea>';
		} else {
			// int(3) is only a display hint
			$types = driver()->types();
			$maxlength = (!preg_match('~int~', $field["type"]) && preg_match('~^(\d+)(,(\d+))?$~', $field["length"], $match)
				? ((preg_match("~binary~", $field["type"]) ? 2 : 1) * $match[1] + ($match[3] ? 1 : 0) + ($match[2] && !$field["unsigned"] ? 1 : 0))
				: ($types[$field["type"]] ? $types[$field["type"]] + ($field["unsigned"] ? 0 : 1) : 0)
			);
			if (JUSH == 'sql' && min_version(5.6) && preg_match('~time~', $field["type"])) {
				$maxlength += 7; // microtime
			}
			// type='date' and type='time' display localized value which may be confusing, type='datetime' uses 'T' as date and time separator
			echo "<input"
				. ((!$has_function || $function === "") && preg_match('~(?<!o)int(?!er)~', $field["type"]) && !preg_match('~\[\]~', $field["full_type"]) ? " type='number'" : "")
				. " value='" . h($value) . "'" . ($maxlength ? " data-maxlength='$maxlength'" : "")
				. (preg_match('~char|binary~', $field["type"]) && $maxlength > 20 ? " size='" . ($maxlength > 99 ? 60 : 40) . "'" : "")
				. "$attrs>"
			;
		}
		echo adminer()->editHint($table, $field, $value);
		// skip 'original'
		$first = 0;
		foreach ($functions as $key => $val) {
			if ($key === "" || !$val) {
				break;
			}
			$first++;
		}
		if ($first && count($functions) > 1) {
			echo script("qsl('td').oninput = partial(skipOriginal, $first);");
		}
	}
}

/** Process edit input field
* @param Field|RoutineField $field
* @return mixed false to leave the original value
*/
function process_input(array $field) {
	if (stripos($field["default"], "GENERATED ALWAYS AS ") === 0) {
		return;
	}
	$idf = bracket_escape($field["field"]);
	$function = idx($_POST["function"], $idf);
	$value = idx($_POST["fields"], $idf);
	if ($field["type"] == "enum" || driver()->enumLength($field)) {
		$value = $value[0];
		if ($value == "orig") {
			return false;
		}
		if ($value == "null") {
			return "NULL";
		}
		$value = substr($value, 4); // 4 - strlen("val-")
	}
	if ($field["auto_increment"] && $value == "") {
		return null;
	}
	if ($function == "orig") {
		return (preg_match('~^CURRENT_TIMESTAMP~i', $field["on_update"]) ? idf_escape($field["field"]) : false);
	}
	if ($function == "NULL") {
		return "NULL";
	}
	if ($field["type"] == "set") {
		$value = implode(",", (array) $value);
	}
	if ($function == "json") {
		$function = "";
		$value = json_decode($value, true);
		if (!is_array($value)) {
			return false; //! report errors
		}
		return $value;
	}
	if (is_blob($field) && ini_bool("file_uploads")) {
		$file = get_file("fields-$idf");
		if (!is_string($file)) {
			return false; //! report errors
		}
		return driver()->quoteBinary($file);
	}
	return adminer()->processInput($field, $value, $function);
}

/** Print results of search in all tables
* @uses $_GET["where"][0]
* @uses $_POST["tables"]
*/
function search_tables(): void {
	$_GET["where"][0]["val"] = $_POST["query"];
	$sep = "<ul>\n";
	foreach (table_status('', true) as $table => $table_status) {
		$name = adminer()->tableName($table_status);
		if (isset($table_status["Engine"]) && $name != "" && (!$_POST["tables"] || in_array($table, $_POST["tables"]))) {
			$result = connection()->query("SELECT" . limit("1 FROM " . table($table), " WHERE " . implode(" AND ", adminer()->selectSearchProcess(fields($table), array())), 1));
			if (!$result || $result->fetch_row()) {
				$print = "<a href='" . h(ME . "select=" . urlencode($table) . "&where[0][op]=" . urlencode($_GET["where"][0]["op"]) . "&where[0][val]=" . urlencode($_GET["where"][0]["val"])) . "'>$name</a>";
				echo "$sep<li>" . ($result ? $print : "<p class='error'>$print: " . error()) . "\n";
				$sep = "";
			}
		}
	}
	echo ($sep ? "<p class='message'>" . lang(9) : "</ul>") . "\n";
}

/** Return events to display help on mouse over
* @param string $command JS expression
* @param int $side 0 top, 1 left
*/
function on_help(string $command, int $side = 0): string {
	return script("mixin(qsl('select, input'), {onmouseover: function (event) { helpMouseover.call(this, event, $command, $side) }, onmouseout: helpMouseout});", "");
}

/** Print edit data form
* @param Field[] $fields
* @param mixed $row
*/
function edit_form(string $table, array $fields, $row, ?bool $update, string $error = ''): void {
	$table_name = adminer()->tableName(table_status1($table, true));
	page_header(
		($update ? lang(10) : lang(11)),
		$error,
		array("select" => array($table, $table_name)),
		$table_name
	);
	adminer()->editRowPrint($table, $fields, $row, $update);
	if ($row === false) {
		echo "<p class='error'>" . lang(12) . "\n";
		return;
	}
	echo "<form action='' method='post' enctype='multipart/form-data' id='form'>\n";
	if (!$fields) {
		echo "<p class='error'>" . lang(13) . "\n";
	} else {
		echo "<table class='layout'>" . script("qsl('table').onkeydown = editingKeydown;");
		$autofocus = !$_POST;
		foreach ($fields as $name => $field) {
			echo "<tr><th>" . adminer()->fieldName($field);
			$default = idx($_GET["set"], bracket_escape($name));
			if ($default === null) {
				$default = $field["default"];
				if ($field["type"] == "bit" && preg_match("~^b'([01]*)'\$~", $default, $regs)) {
					$default = $regs[1];
				}
				if (JUSH == "sql" && preg_match('~binary~', $field["type"])) {
					$default = bin2hex($default); // same as UNHEX
				}
			}
			$value = ($row !== null
				? ($row[$name] != "" && JUSH == "sql" && preg_match("~enum|set~", $field["type"]) && is_array($row[$name])
					? implode(",", $row[$name])
					: (is_bool($row[$name]) ? +$row[$name] : $row[$name])
				)
				: (!$update && $field["auto_increment"]
					? ""
					: (isset($_GET["select"]) ? false : $default)
				)
			);
			if (!$_POST["save"] && is_string($value)) {
				$value = adminer()->editVal($value, $field);
			}
			$function = ($_POST["save"]
				? idx($_POST["function"], $name, "")
				: ($update && preg_match('~^CURRENT_TIMESTAMP~i', $field["on_update"])
					? "now"
					: ($value === false ? null : ($value !== null ? '' : 'NULL'))
				)
			);
			if (!$_POST && !$update && $value == $field["default"] && preg_match('~^[\w.]+\(~', $value)) {
				$function = "SQL";
			}
			if (preg_match("~time~", $field["type"]) && preg_match('~^CURRENT_TIMESTAMP~i', $value)) {
				$value = "";
				$function = "now";
			}
			if ($field["type"] == "uuid" && $value == "uuid()") {
				$value = "";
				$function = "uuid";
			}
			if ($autofocus !== false) {
				$autofocus = ($field["auto_increment"] || $function == "now" || $function == "uuid" ? null : true); // null - don't autofocus this input but check the next one
			}
			input($field, $value, $function, $autofocus);
			if ($autofocus) {
				$autofocus = false;
			}
			echo "\n";
		}
		if (!support("table") && !fields($table)) {
			echo "<tr>"
				. "<th><input name='field_keys[]'>"
				. script("qsl('input').oninput = fieldChange;")
				. "<td class='function'>" . html_select("field_funs[]", adminer()->editFunctions(array("null" => isset($_GET["select"]))))
				. "<td><input name='field_vals[]'>"
				. "\n"
			;
		}
		echo "</table>\n";
	}
	echo "<p>\n";
	if ($fields) {
		echo "<input type='submit' value='" . lang(14) . "'>\n";
		if (!isset($_GET["select"])) {
			echo "<input type='submit' name='insert' value='" . ($update
				? lang(15)
				: lang(16)
			) . "' title='Ctrl+Shift+Enter'>\n";
			echo ($update ? script("qsl('input').onclick = function () { return !ajaxForm(this.form, '" . lang(17) . "â€¦', this); };") : "");
		}
	}
	echo ($update ? "<input type='submit' name='delete' value='" . lang(18) . "'>" . confirm() . "\n" : "");
	if (isset($_GET["select"])) {
		hidden_fields(array("check" => (array) $_POST["check"], "clone" => $_POST["clone"], "all" => $_POST["all"]));
	}
	echo input_hidden("referer", (isset($_POST["referer"]) ? $_POST["referer"] : $_SERVER["HTTP_REFERER"]));
	echo input_hidden("save", 1);
	echo input_token();
	echo "</form>\n";
}

/** Shorten UTF-8 string
* @return string escaped string with appended ...
*/
function shorten_utf8(string $string, int $length = 80, string $suffix = ""): string {
	if (!preg_match("(^(" . repeat_pattern("[\t\r\n -\x{10FFFF}]", $length) . ")($)?)u", $string, $match)) { // ~s causes trash in $match[2] under some PHP versions, (.|\n) is slow
		preg_match("(^(" . repeat_pattern("[\t\r\n -~]", $length) . ")($)?)", $string, $match);
	}
	return h($match[1]) . $suffix . (isset($match[2]) ? "" : "<i>â€¦</i>");
}

/** Get button with icon */
function icon(string $icon, string $name, string $html, string $title): string {
	return "<button type='submit' name='$name' title='" . h($title) . "' class='icon icon-$icon'><span>$html</span></button>";
}


// used only in compiled file
if (isset($_GET["file"])) {
	?>
<?php
if (substr(VERSION, -4) != '-dev') {
	if ($_SERVER["HTTP_IF_MODIFIED_SINCE"]) {
		header("HTTP/1.1 304 Not Modified");
		exit;
	}
	header("Expires: " . gmdate("D, d M Y H:i:s", time() + 365*24*60*60) . " GMT");
	header("Last-Modified: " . gmdate("D, d M Y H:i:s") . " GMT");
	header("Cache-Control: immutable");
}

@ini_set("zlib.output_compression", '1'); // @ - may be disabled

if ($_GET["file"] == "default.css") {
	header("Content-Type: text/css; charset=utf-8");
	echo lzw_decompress("h:M‡±h´ÄgÌĞ±ÜÍŒ\"PÑiÒm„™cQCa¤é	2Ã³éˆŞd<Ìfóa¼ä:;NBˆqœR;1Lf³9ÈŞu7&)¤l;3ÍÑñÈÀJ/‹†CQXÊr2MÆaäi0›„ƒ)°ìe:LuÃhæ-9ÕÍ23lÈÎi7†³màZw4™†Ñš<-•ÒÌ´¹!†U,—ŒFÃ©”vt2‘S,¬äa´Ò‡FêVXúa˜Nqã)“-—ÖÎÇœhê:n5û9ÈY¨;jµ”-Ş÷_‘9krùœÙ“;.ĞtTqËo¦0‹³­Öò®{íóyùı\rçHnìGS™ Zh²œ;¼i^ÀuxøWÎ’C@Äö¤©k€Ò=¡Ğb©Ëâì¼/AØà0¤+Â(ÚÁ°lÂÉÂ\\ê Ãxè:\rèÀb8\0æ–0!\0FÆ\nB”Íã(Ò3 \r\\ºÛêÈ„a¼„œ'Iâ|ê(iš\n‹\r©¸ú4Oüg@4ÁC’î¼†º@@†!ÄQB°İ	Â°¸c¤ÊÂ¯Äq,\r1EhèÈ&2PZ‡¦ğiGûH9G’\"v§ê’¢££¤œ4r”ÆñÍDĞR¤\n†pJë-A“|/.¯cê“Du·£¤ö:,˜Ê=°¢RÅ]U5¥mVÁkÍLLQ@-\\ª¦ËŒ@9Áã%ÚSrÁÎñMPDãÂIa\rƒ(YY\\ã@XõpÃê:£p÷lLC —Åñè¸ƒÍÊO,\rÆ2]7œ?m06ä»pÜTÑÍaÒ¥Cœ;_Ë—ÑyÈ´d‘>¨²bnğ…«n¼Ü£3÷X¾€ö8\rí[Ë€-)Ûi>V[Yãy&L3¯#ÌX|Õ	†X \\Ã¹`ËC§ç˜å#ÑÙHÉÌ2Ê2.# ö‹Zƒ`Â<¾ãs®·¹ªÃ’£º\0uœhÖ¾—¥M²Í_\niZeO/CÓ’_†`3İòğ1>‹=Ğk3£…‰R/;ä/dÛÜ\0ú‹ŒãŞÚµmùúò¾¤7/«ÖAÎXƒÂÿ„°“Ãq.½sáL£ı— :\$ÉF¢—¸ª¾£‚w‰8óß¾~«HÔj…­\"¨¼œ•¹Ô³7gSõä±âFLéÎ¯çQò_¤’O'WØö]c=ı5¾1X~7;˜™iş´\rí*\n’¨JS1Z¦™ø£ØÆßÍcå‚tœüAÔVí86fĞdÃy;Y]©õzIÀp¡Ñû§ğc‰3®YË]}Â˜@¡\$.+”1¶'>ZÃcpdàéÒGLæá„#kô8PzœYÒAuÏvİ]s9‰ÑØ_AqÎÁ„:†ÆÅ\nK€hB¼;­ÖŠXbAHq,âCIÉ`†‚çj¹S[ËŒ¶1ÆVÓrŠñÔ;¶pŞBÃÛ)#é‰;4ÌHñÒ/*Õ<Â3L Á;lfª\n¶s\$K`Ğ}ÆôÕ”£¾7ƒjx`d–%j] ¸4œ—Y¤–HbY ØJ`¤GG ’.ÅÜK‚òfÊI©)2ÂŠMfÖ¸İX‰RC‰¸Ì±V,©ÛÑ~g\0è‚àg6İ:õ[jí1H½:AlIq©u3\"™êæq¤æ|8<9s'ãQ]JÊ|Ğ\0Â`p ³îƒ«‰jf„OÆbĞÉú¬¨q¬¢\$é©²Ã1J¹>RœH(Ç”q\n#rŠ’à@e(yóVJµ0¡QÒˆ£òˆ6†Pæ[C:·Gä¼‘ İ4©‘Ò^ÓğÃPZŠµ\\´‘è(\nÖ)š~¦´°9R%×Sj·{‰7ä0Ş_šÇs	z|8ÅHê	\"@Ü#9DVLÅ\$H5ÔWJ@—…z®a¿J Ä^	‘)®2\nQvÀÔ]ëÇ†ÄÁ˜‰j (A¸Ó°BB05´6†bË°][ŒèkªA•wvkgôÆ´öºÕ+k[jm„zc¶}èMyDZií\$5e˜«Ê·°º	”A˜ CY%.W€b*ë®¼‚.­Ùóq/%}BÌXˆ­çZV337‡Ê»a™„€ºòŞwW[áLQÊŞ²ü_È2`Ç1IÑi,÷æ›£’Mf&(s-˜ä˜ëÂAÄ°Ø*””DwØÄTNÀÉ»ÅjX\$éxª+;ĞğËFÚ93µJkÂ™S;·§ÁqR{>l;B1AÈIâb) (6±­r÷\rİ\rÚ‡’Ú‚ìZ‘R^SOy/“ŞM#ÆÏ9{k„àê¸v\"úKCâJƒ¨rEo\0øÌ\\,Ñ|faÍš†³hI“©/oÌ4Äk^pî1HÈ^“ÍphÇ¡VÁvox@ø`ígŸ&(ùˆ­ü;›ƒ~ÇzÌ6×8¯*°ÆÜ5®Ü‰±E ÁÂp†éâîÓ˜˜¤´3“öÅ†gŸ™rDÑLó)4g{»ˆä½å³©—Lš&ú>è„»¢ØÚZì7¡\0ú°ÌŠ@×ĞÓÛœffÅRVhÖ²çIŠÛˆ½âğrÓw)‹ ‚„=x^˜,k’Ÿ2ôÒİ“jàbël0uë\"¬fp¨¸1ñRI¿ƒz[]¤wpN6dIªzëõån.7X{;ÁÈ3ØË-I	‹âûü7pjÃ¢R#ª,ù_-ĞüÂ[ó>3À\\æêÛWqŞq”JÖ˜uh£‡ĞFbLÁKÔåçyVÄ¾©¦ÃŞÑ•®µªüVœîÃf{K}S ÊŞ…‰Mş‡·Í€¼¦.M¶\\ªix¸bÁ¡1‡+£Î±?<Å3ê~HıÓ\$÷\\Ğ2Û\$î eØ6tÔOÌˆã\$s¼¼©xÄşx•ó§CánSkVÄÉ=z6½‰¡Ê'Ã¦äNaŸ¢Ö¸hŒÜü¸º±ı¯R¤å™£8g‰¢äÊw:_³î­íÿêÒ’IRKÃ¨.½nkVU+dwj™§%³`#,{é†³ËğÊƒY‡ı×õ(oÕ¾Éğ.¨c‚0gâDXOk†7®èKäÎlÒÍhx;ÏØ İƒLû´\$09*–9 ÜhNrüMÕ.>\0ØrP9ï\$Èg	\0\$\\Fó*²d'ÎõLå:‹bú—ğ42Àô¢ğ9Àğ@ÂHnbì-¤óE #ÄœÉÃ êrPY‚ê¨ tÍ Ø\nğ5.©àÊâî\$op l€X\n@`\r€	àˆ\r€Ğ Î ¦ ’ ‚	 ÊàêğÚ Î	@Ú@Ú\n ƒ †	\0j@ƒQ@™1\rÀ‚@“ ¢	\$p	 V\0ò``\n\0¨\n Ğ\n@¨' ìÀ¤\n\0`\rÀÚ ¬	à’\rà¤ ´\0Ğr°æÀò	\0„`‚	àî {	,\"¨È^PŸ0¥\n¬4±\n0·¤ˆ.0ÃpËğÓ\rpÛ\rğãpëğópûñqñQ0ß%€ÑÑ1Q8\n Ô\0ôkÊÈ¼\0^—àÒ\0`àÚ@´àÈ>\nÑo1w±,Y	h*=Š¡P¦:Ñ–VƒïĞ¸.q£ÅÍ\rÕ\r‘péĞñ1ÁÑQ	ÑÑ1× ƒ`Ññ/17±ëñò\r ^Àä\"y`\nÀ Œ# ˜\0ê	 p\n€ò\n€š`Œ ˆr ”Q†ğ¦bç1Ò3\n°¯#°µ#ğ¼1¥\$q«\$Ñ±%0å%q½%Ğù&Ç&qÍ ƒ&ñ'1Ú\rR}16	 ï@b\r`µ`Ü\rÀˆ	€ŞÀÌ€dàª€¨	j\n¯``À†\n€œ`dcÑP–€,ò1R×Ÿ\$¿rIÒO ‚	Q	òY32b1É&‘Ï01ÓÑÙ ’Ó fÀÏ\0ª\0¤ Îf€\0j\n f`â	 ®\n`´@˜\$n=`†\0ÈÒv nIĞ\$ÿP(Âd'Ëğô„Äà·gÉ6‘™-Šƒ-ÒC7Rçà‡ —	4à ô-1Ë&±Ñ2t\rô\"\n 	H*@	ˆ`\n ¤ è	àòlÕ2¿,z\rì~È è\r—Fìth‰Šö€Ø ëmõäÄì´z”~¡\0]GÌF\\¥×I€\\¥£}ItC\nÁT„}ªØ×IEJ\rx×ÉûÂ>ÙMp‹„IHô~êäfht„ë¯.b…—xYEìiK´ªoj\nğíÅLÀŞtr×.À~d»H‡2U4©Gà\\Aê‚ç4ş„uPtŞÃÕ½è° òàÍL/¿P×	\"G!RîÎMtŸO-Ìµ<#õAPuI‡ëRè\$“c’¹ÃD‹ÆŠ €§¢-‚ÃGâ´O`Pv§^W@tH;Q°µRÄ™Õ\$´©gKèF<\rR*\$4®' ó¨ĞÈÊ[í°ÛIªó­UmÑÆh:+ş¼5@/­l¾I¾ªí2¦‚^\0ODøšª¬Ø\rR'Â\rèTĞ­[êÖ÷ÄÄª®«MCëMÃZ4æE B\"æ`ö‚´euNí,ä™¬é]Ïğtú\rª`Ü@hö*\r¶.Vƒ–%Ú!MBlPF™Ï\"Øï&Õ/@îv\\CŞï©:mMgnò®öÊi8˜I2\rpívjí©Æ÷ï+Z mT©ueõÕfv>f´Ğ˜Ö`DU[ZTÏVĞCàµTğ\r–¹Uv‹kõ^×¦øLëÙb/¾K¶Sev2÷ubvÇOVDğÖImÕ\$ò%ÖX?udç!W•|,\rø+îµcnUe×ZÆÄÊ–€şöë-~X¯ºûîÀêÔöBGd¶\$i¶çMv!t#Lì3o·UI—O—u?ZweRÏ ëcwª. `È¡iøñ\rb§% ú");
} elseif ($_GET["file"] == "dark.css") {
	header("Content-Type: text/css; charset=utf-8");
	echo lzw_decompress("h:M‡±h´ÄgÆÈh0ÁLĞàd91¢S!¤Û	Fƒ!°æ\"-6N‘€ÄbdGgÓ°Â:;Nr£)öc7›\rç(HØb81˜†s9¼¤Ük\rçc)Êm8O•VA¡Âc1”c34Of*’ª- P¨‚1©”r41Ùî6˜Ìd2ŒÖ•®Ûo½ÜÌ#3—‰–BÇf#	ŒÖg9Î¦êØŒfc\rÇI™ĞÂb6E‡C&¬Ğ,buÄêm7aVã•ÂÁs²#m!ôèhµårùœŞv\\3\rL:SA”Âdk5İnÇ·×ìšıÊaF†¸3é˜Òe6fS¦ëy¾óør!ÇLú -ÎK,Ì3Lâ@º“J¶ƒË²¢*J äìµ£¤‚»	¸ğ—¹Ášb©cèà9­ˆê9¹¤æ@ÏÔè¿ÃHÜ8£ \\·Ãê6>«`ğÅ¸Ş;‡Aˆà<T™'¨p&q´qEˆê4Å\rl­…ÃhÂ<5#pÏÈR Ñ#I„İ%„êfBIØŞÜ²”¨>…Ê«29<«åCîj2¯î»¦¶7j¬“8jÒìc(nÔÄç?(a\0Å@”5*3:Î´æ6Œ£˜æ0Œã-àAÀlL›•PÆ4@ÊÉ°ê\$¡H¥4 n31¶æ1Ítò0®áÍ™9ŒƒéWO!¨r¼ÚÔØÜÛÕèHÈ†£Ã9ŒQ°Â96èF±¬«<ø7°\rœ-xC\n Üã®@Òø…ÜÔƒ:\$iÜØ¶m«ªË4íKid¬²{\n6\r–…xhË‹â#^'4Vø@aÍÇ<´#h0¦Sæ-…c¸Ö9‰+pŠ«Ša2Ôcy†h®BO\$Áç9öw‡iX›É”ùVY9*r÷Htm	@bÖÑ|@ü/€l’\$z¦­ +Ô%p2l‹˜É.õØúÕÛìÄ7ï;Ç&{ÀËm„€X¨C<l9ğí6x9ïmìò¤ƒ¯À­7RüÀ0\\ê4Î÷PÈ)AÈoÀx„ÄÚqÍO#¸¥Èf[;»ª6~PÛ\rŒa¸ÊTGT0„èìu¸ŞŸ¾³Ş\n3ğ\\ \\ÊƒJ©udªCGÀ§©PZ÷>“³Áûd8ÖÒ¨èéñ½ïåôC?V…·dLğÅL.(tiƒ’­>«,ôƒÖLÀ");
} elseif ($_GET["file"] == "functions.js") {
	header("Content-Type: text/javascript; charset=utf-8");
	echo lzw_decompress("':œÌ¢™Ğäi1ã°P(^*æS €Ìi9ADSa”Úe7ELG˜\$pË	7œQÀÂr0›`cI¸Ï+KeólT&“±Øü„º 2LÆ©°ès\rôƒyŒëE:N(¡ÔänOè48ô‚²*‚ŒÇSt\$Òo°NbˆvPrw¡”ğtˆ` Mpé^°\n/rôTø|ªU«‘qÄêe9Jrk½Ó9R9\na‡Øl>#Š›1©5`A#’İ´©tÂeƒÍ¶“¹”úB¢Y¨ôš]6ŸQ©™*µ{5k\rˆ°ïì•‰]¦×m:[î'3f{e)¼âï·ü‹Ö*ÑÈÃŞ“è<7Ìn‹	Ï¯ÆıE¸áÌ\\¦Ã Ğ¡\0b.´m* ‰\"\0Â6\rÒÊª\r‚êø¥-Ûl™·)ºXÚ§òÆà¨ÊB”¦)Ê‚¤È¹‰œ®¿\"pŞ¤‰ƒJ\nê­KbÜ¸=£›ß®ï›ò0O¼`Ä¼Lh@ÇÅŒ›*Ë³,Û¾90ƒà»¾Í\"ŠR<‹GNÌx1Áãbj3¢Ë\0î4ÀJˆĞÒR^3Åª|4:ñØİ;¦Atı°ïÌó1MSd8+ˆä;£\$İG´6®ÌÃsÊÂ=¬æõ„ä˜!pÂ8`ò\rÊhØ¼Îs¨æÊ;ˆ@Ê/³/RQàQM5İ°S55QUmXC=f†#ì-¢2í‡/×«ÉLóHA5Í°‹£(¬@¯£”7Q×ÁqŠÿYµ”ù0;Õï?Ô¡lÛô5)D³eÚ4RDs|Ç”¨ÓÔC=1MH¯:àSáÙQT–5SUÕ°…™:+|kàDç`4ø¶(ïdçhXWøİYPç‘äÖ¦ÓT#˜æ4Œë\0í²ê€Ì9\rí¸Ş¯hV:Nh¥î'ŒCSã«ë:Ş€\r£HğšÙ:¨è¼zxå¨Ø2R1Xº*5Œ©\"j‚m[f*ê–j(-îƒÎc¼j/ºÁ#I-hÉGmêàÚ7Ñ\0†)ŠkÓU¡^ë	¬éÍÏL÷¸¶1\rãz:0Âí#0Òp}Ò!ókš8ğö¢rb2¯)\0Â1#¶\0Ò3næXÃk ¯àİß£¡\0~ã„×©Érƒ(N.±]Ïw]qpR\"*\rã8ÏèÑ°Ò1\r30è<ŞíÇJ–?QÕ½b,ƒÈ¯a‹½ô¾µnC\"ÀS§é#ĞP	ÁØ`‚+¢80&?O%å£`èŠ“ê#°=„8ò@	ÕÓùç¨2³ôf×1˜\r®°³§RÃHe~¤Ğİ!óx¼J¸b3	=C`ß¹«hm¼†@ÂU›q8¾ÀÔâÁ\0D%õ_­¨Aq‘j.Eğ\\È¤dVæ	Äè ®Q’,Ï&Ã˜š!`‚d,‡€àF(s°H¤E¸Zœb\nÆaá’B¬¨á«l)Åu(Â2¾¡ò~ĞõÑCù6šxw,T)Ã^jáÔ™'’~\"(@A%¤l‹’åÀÅâ¸HKÉ^Uç!º1CÌ^â<9ïZI™€¿%šp À—•r´ [Ã6ÄöGêòJä†:ešÍ'w\n„Ş#ñ…µÀĞN tÌğ^ç‚¦“9âRÁ|È;@¼Èùn\$ ‚sø³N–îÁu#á””•Ô{…š`º¬Òj+D6ˆ˜IÅ˜ci‹p›N`ÜÈ]¡Tù‘Ğ\\šÃ\"m=€œ—êRhüa¥±7Ñ¢+LÁˆ.@ÔSzrACÍ.ˆÙTÄúL\\òĞzÁ\"¨ÂBóì”ä}¡Ñ3HİV§àù½¼7‹X§±íÜÓ9Ñ:§dîŞyOJÒáC{bÁ¸C0èĞìŸ&bd†àz\np+ ¼âN\n-hŠ…],Ì\n+õ€e‹`D‰‡<É¬ÆŸS*BYĞĞ<Î²«0† ÂDº ORpá@-n¬\nıV@öë½²Ql0Û0N	Š”½ 0Nä’Vi\rĞ¸0¬+¢åÁ¹…x@†Â`d},¾dEZ8l2à€7¼D€èIÒsÓl‚\0y{ë#o„Ô8Pè—ñù•}Ø#ËŞšB·½ï	â€C{ã	ŸQ¡%væY\n°…é2ëBè@»Ş£`n\röÜí0·„0ødÂ…\$<8–j~ABW/¡‘SN’¯ôØh¤ÀöU p\$ï¨ç§ŠqŞ	{&Äø¨Ø@}aq–R6\n<C[\rCA«KáÏ!<‰ˆ¢hyä}Î\$I|Ÿq:¥Ô_”D°¸ı:—Vğ\$‚Ì*Uë!.ó\nnY®j/Ëèg±ú…èló\rÆ ’°pÓ89Ğ‚ğgBdòŸá^wD~ò­KÎ¥	|5¤å%€¦Ü¹È¾`«ËÅİæTFè!ÚĞ™´—ÇÜâĞ¤Á9…WÏ3ÊÕ&mK6}bNÜ¨Õå€ïÏğb\rm²³ùyĞ/Ç‘²	\n2)8sLŸ’9”A0/I¼1·Eò¢V¶	˜Rş‡KèYÎ¶]áÊï’p×Ÿô|\"¤î\0é¶6`' Úa–”ã0í\"RÉ/RÀoåXGİª5]YwÛƒ‘2Óœ|”†Ğ¶õPƒßÚornPüö-©›vPA;\0OÈDÀ¨Í“ËU2AÅBk‚ 	äœ‡“¦^b\\Qßï’D^`ŒüPŠ­\r±	u^Ü˜Bql#ÁÏ\\¿y;&¡â'\$@¦æ—`s3h€Ùç˜‹{ÂO\$7Œ22Ø`¬b	Ğ6Ø^[cUµê=‡¦	ŞÃÚú>	ø›ëîÙ\\©­Dğ¸@?°áp2°gX\$±aŸmŞë'r½Ğ”ÆÇ¨\naBºp\\ö]x!! ­x¡±–rá4Cvõ½÷Mß“¸ÀlÜqF¨ŒÃ()³v^ş_è@r‹¶Ô16féÇÏƒõ-<@{<µ?¦s2çô›¥Õu6ıİ¨;¡et(L[ªÖªÍhÌ‰T&MÑ`à+Ft:\"‚Ş‹üŞíŒGZÿMşÌo²b¯Œn.BBdëÆt¡.J±¬ÎŠ#Ì§\r<Œş#À]´¯CZy-ØİÈ.4İÆhoù°Z\r«*şé\"0,ÿ„\"i€î*î†¨ıÇ4‰@zPrz\0ÊL\0îÉ]	¢;Ëx<Ğ6ù”ëÏšáP©ı\n‚¢€t\\‚\n«\0~%û¯Îe‚\räê†\0ª-°j „Îz/üÍ	<í0&XKprï=(÷È\"¶o‚03¯Şº‰¸xÍĞ5€ëc0ùmÖâÅ\"¡\0*K\0bA\0©RìâxsĞ ŞÍ‹\0àA(üÎ‘:ë‘\n\"ÎKÅ¼oÔ/0`b¢:\"°sª:0¾Ğh.ëĞåNC‡AÎ’²ğT/­>y‚äo¥¨¯Q¸`VfîÅåµ€Èİ¤>'4êLA	î	®Şªª9±dtìì§[FÖ n¢İ±s@Êv¤²\nÄw¥nQÃØàÎ­úÎz€èb¢1¯„Y%Ó…’ICÙ\"`\\²hÄÉãÈe‹.ïh\rg’L²4¸BÌ/ V<r#\$D\"Š^%àÜLğcñÉGS’R§ÂêD–2\0BMeØ”(Î\"‘Òˆ¤™\"šP…~Älï\$ Tâ%¡\"Ïx¬(ç!â(Z\r ~-¤ÚÌøÏÎárwlÚòĞ—pÈıÀø ù@ù&MR/r¯N<úGæü B¦pru\0ğ¯2y'®’Z30`Şİ²VJÍ˜²\"Ìµqú\rh)hY'Åƒ+­¾Õ-Âûh²àBxÃæà^rÂ\r€W2ëØ]ä”Ö+Â*Jí¥á338º<úPØ‹¿\n#8+Ã#3.ÛÌãrKqÌf‡êƒNe2è»'ğPøp^woÄğr`»0Î’én\\éÀ»9pl=“4 Fhå±Î^¢\\«î©;o:ÑÒ\0`ø}­V`¸`¸ H±‘­‘°|o‹ğøßÈ ZéÓï°}Oñ\"Ç78¢¼À¦a\0Ìİ(\$Ç³	P\08ÀÒU\"½ã´_±eÙd\\%ÏÕP°Rs1ÒS “*b³I1ƒóu;N<­\0çCÀè	fêålC1xQÄ™JÍ;¢>üT…AFöq¹(T©G¤¿9“ÔÄ´ Ã.²²-%º=€CLpté1“°åÇJÁ!ŒügBó.\":÷/·-¯ÕJÉ¨ñ”²ÔŠõ?Ø&ÏĞı-ëL³›vX4)AĞïRk X3ñNªÛ#æ*™SN9Q5²uTÀI²\ru'1U4³•P¤²>L715`º/ìqCô F÷T“šgMÉ-ÔsÈlÕ¼ÓqLƒní @-ƒˆ´%Ú*hÄÕ	şú£#`Ú¶âHÀmòÏOğï @!÷¢æà¶¢øhóCTó€_@@¸@ºïXz€¸€HÊòuôœP°š•TÏu£+.†\0’ŠTørLÁµĞÛ£Ød/‰O¤úâ“*€Ü’•Œ¦jnZ5z rxykdC~¶/7oğh®]…âû(\ræ†P…îú±lëQqG\$xÕ`Ê\npMƒ´à„A ág\n9,M¢n\r¦ÛÖ:+‡Úíà¦}äÍQ†Yi`ç\rÉ–nq6*f¦MâË¬¾QÓëkâ•q	Y–ß\\(‹msßàĞ+€Ì/6ÖÁ†á,Çt	ÀQonWpPN\r‚ª‹t[nâ•eÖğ¶w«Â0\$\rL+mk–nÖ@„0/\$á‡Ê!­LŠ˜5Fì/ Û	BÀ( ëñãFKáF¬Ì×u\"@ ’Ô|\$5Ô¸­½!ÆÍ#2Üb@ÃO²èË‡X¯-8)ìÀÌŒ@˜)B*‚w”½·š\"€®Ú¬—•cÈÁzˆÅzêb@d\n jæÎq|—4#„Ìe!R•>§J“{©,×‹\nf}¦†ıÊosæ€	 nÅtè)v…[•?Ç>:—g\0j	ëı£	*¥ÇºWè”)Ì„¢’·E¦¼ÇQĞ‘€n¾\"³dö&­F˜sÒ£Gä•Ëßƒà¤”8 ¯b5„°oSé ĞxB=‡”ªªSr¼/§4\0èú¥u„³®Ë\"lĞ«Şêâ8»Ø”¡‰¡Š(×Šfß‚4½ôìGÈ½êÁ	ÖX,!B3õÕè5ì`Â ô´ô€Vôû` bá€Å\$ÅL*›;Tæ#TëX¼ÒÏÕŒ)CŒuûØÌ=‘›X×¸ß8æ˜ëàM++­àhMFĞ¯!4uQòÿP®)D“<•5“ÑÍ3(öL?¶Q11šÇ‰Íd±Ç‰¹ˆu²û¸]“Œ¼XÄİ\0¡jˆjbçúmd‰@È#®º,\0Š1‚UT˜'P%ê¨¬XFØøXanî3ã6%ëšã””WrğÍHèæp.òÕ g(²¼\$ ]m`a—ß™YÌ°&à0 z·ËXkÌv™–†ËÔ\r¢ÁŒÀÃCñ>`‰Ò[¢ 9º*lŞ¹Â`ßœ¹™¤†tƒ}ìyŸÄm—ÂÌú³†\\¹†Â#dÂxÿ3KKÌ}E‡T*å´>…çuGL“â1®y“â¡3:ßZ§”` GÂ‰YBm¸²ÃÂ\\,=àOxËtõ¤m‘‹.â÷¡ İ@Éš¸ƒš¥KRy­:”)Í¬zxš£”¼I!2¦ÍLêî…®Z„Z/™‚-ˆ Èì©8+d¼lïÑs£ù—¤t†0’¸Û¨‚JŒ@[°k\0á2|T¯d˜sª–ÅA{Jú%u\"ÀÒ‰ ÒØ°]KÆ™`v‚‹ì)^?Ä\0ä¶ ÓY´¨´¬L\r,\\é[,÷À·\0I\n ·¬`»`»\\Ù:Á­6ƒLÁ6ñ›'SUXµ]Wu`ûÅ¸ƒş\$x\rƒµú[8«ÀÆ™qc'vf›K½´58XªuˆÑ;5a¹[™¹ËÓº3Çºc(mÂ¬.hRW™cƒ¦ªÌsVnò\r¨gfœ&G€›ƒì´×ò²^ù¯› å›bÌšŸY¸çY2«5yÖXUg“5y¯Ó)ŸĞ9®0-94ªĞvY¯¶®qI'‡ItšL©BQ¯ñC‹»Bd6 SYšeÓ5ëì¿ÖQĞ˜1²ó\nõœF\rùµuÚ‚í']Å…¯±‘ñ'P€ó	B\rÙÖ/,p\"àXv€¦*@áÆr¶A²À§ùîƒı#=\nÀÔ  Ğ\nœÀ›0èlĞnlİÑİ /òókï¸|ª;¼ûÈ5ÆÙõCÙœt­K•\0cŸ®Wx&ÊoÒ#«c?.ı\"²ë‘2w`ùè[s\\°ˆu)ÒÇ€+Ûù?å§N¿Â¤u«7Ù.KÙ|ôu¨9 pƒdêõÚı‚\\¯àÑuÅXĞàAÜ¶üÌ¬\0öÇ\0ÄıÉØç£.ÈWÛ@ÚŒ=ÌMS=¡Àı…SÛë …TĞğòçQRåµ¶¸¨®`2’‹yÓó[DEÕC¼“áî¥u”cÅxZR|â6ëÆh¤Ğ}\n¼úÔ=e#+ÇÓÜeÔ=R|‘Cü~å}”ó¾}ê!]_,æ%Ğ´ûOŞ^I\"	Ìç€u€×d¨Ä\n€Ò#æŸ‹y ªôç;ÓüfæÜ (º¸¨+t\" î% ×1>}ä;DşÂóŸºtŠÑuÀã^\$âT>`ªØ]^ßI@VœëÄFëÄœMFm…Å§ùÅøQ¶Œ&Üé^U¬Ô†ë9P€aåyñÕoÄ`qÔL÷ê]C|ÓSòW5ïID/?1s^æé(ì]çòÃõ\r6²Máä,ñŸ@ñååÏÖ°Lï\"zŒãj¢jç÷”ÔA²»Ñy{{ŒO÷bm¸òûIİa- ä¯\$™j#õù‡ù°bÓŸ£.ÕIÓ{àú¬MhV‰g6ù‰ˆÀ»ó_­ÆûÊûÏhÉiĞ Sı«6äõ¯E‚ïÇ©ºÊHRS\\‚ñ·Ä¹ÙÏ¯;+àfæ7¸\0&m;O\0U³À‹Ìº#öD†`xmØ›OŒ-“²0¡›Ì*ûRÌô-’ï·èoS¡ú˜nÒ—e*Œ“¸À¼-–;Q³\$(1q÷Ôùåh˜T\"âqp¸/k–L*'à!ÑeŒİ’õ\nÜgLŒTÚ ÂR4@*A0ñaìVR•¨~„fÁ\\ğY?\$ÊuIÁ„­NÂóÄĞ\$f¤Ôƒğ€èv©…%l\0TŠ(Zø: í¯2)šL™tíˆ*>Pd@ÊO!¨3B(­PŒ„)O½(6A¹½  ñD ÁÒâ\$è)“\0á\$4HLÂ’É‰TÊ¦Bà‡ íĞ£ÚC‘¾&ğ6Àv‹8bºÌH^C‡º\0A5xö\r Š”¿™m¡2YñàDÑ ß™ôıÀC_T	ï\0'•ªİMúº…2•F«µŒ\r^óïÂŞüæœã¦\r†ûRb°¿6Ş£{‡hlš`dÖ?±3)Ä£ÙÇ8óCa†Ãw)›ÈfĞ#eK]{\nC~ÎX¼e†KØf@¶i‡ÇØ\\y?Í°§Ä‰?LûM±>9 Ù\n|ÆC©à/,bI2 ÛâxÕ¯œàn‡³%y’–åÁLè!„SÓÎU>§Ô€lTæBf{ÀPÌV³ı'0.?ƒA-''ŸäçÁ€‚ƒBY¬íˆ;T2ÅğDP`('ƒ'P—b´X£Õ¨Niëšß-x±2,€p‹0ÒB*6÷~°ˆLŠ¾VHX04Æj¬ AP^¢Ö@ÊÓ9.A%­-yl\\¬2‰€k\"iqòUÁ¡]A\\‹;¡¹ÅÕ¬íü,¼g\"ì2ÂÆ0\"Ø@aÂ]ˆÕ5 scÑeã0¹ÍÆª5‡òÊÃ0²1ê\0ñ¸MFBŒmÈĞ…bÒÆ\$ÆàÛJæ]\$vG¨Ê‹]±ªFñO¬!8^@CcìŒÒ4Íg'´Qc£Ç@	àS£ï@Np\"Ç´\$¹r³uFàY2ÍÇŒ ¦¤h‚\nQë`çy`H@[ÃJÅæ‹ˆ€ÀğÒ¹€´å -%ĞHö”Š?øWqä€é ‡<\0-ğ£@Z½qV4é‹ c:Ç¨ı|.Ùs”l‚úX%\n)É|0lŒXÔ?×9Fíò0`0l\r€dÖcOÈúFÁ‚¡g##8£Èº4ê˜„AƒcÀœæî\n¹Q±ºÈ@V@²À ¥\nIR]\n€ôä|(•¥À5Ó!<”p›^„ñ¡!F/á)Alã\nZÄv9d{lsØô©¨é›ò:²\\œvÈÁ¹?ªåW1Pü”£È!v\0¢?_!TŒMĞU_+Œğ (^ZN¢`%L	àN4!—•Ä[9¸Ñy>3Í\0Æ5Î0.7A<¦ÉtãA/\0†5Q%ÜŒKz¥³AÁ(=’¡•/š¡&r@É¤ Rk,« Ææ¤Ñ»Çà¯Ršì§VÃ	ÿĞ¶P»ñ¢R4#`çlplRRµ•ğI&!h@ä¿à3 LÒñrÊÔƒÖ[ái,‚ w9:QR!`<„„µêç(Ô¼ÉĞXE„r¯IÿÄ4Ét*±W7J£‡1«6+Â\"7šÌÏæÅ9µÅÆxˆX#U1cŠ`ä±—Pï^ìÇ=­\$\"²Â	é‹¥œ@Ã¯‹Nãœ‚<ƒö!Q°’,\rÒÈ P4 ¬Ô§|Ğò%>˜x§ºŒ¶0h`l¦Uà0*XÀøóCò‰°Ò&”<‰¦8é:\n`aïØç—fŸ ²gÓtqdÚ}‚R%Â²i&â‚UGµËÈZo\0R›ĞÓføw·î©õŒ28gÌ¤jiÆ	‰ÔÕt«	šMÌ\r@o!qÍ0ÙA–É=ˆ#c`¡35e®ĞóIP<Ê‘.ƒ×\$e“¢V‹•¤~y¸pà.BŸV=@’²mô.#.e(%é]’ê%rÓÓO˜ëÉ-´êíldÈÇ©jz3×\\‡\$ĞÌ©f2n¾(¤ËJÁ=hÙºíÈàu•yœ“øe\r@©9«LàËK@²)‚”ú@Hc¸÷…a=¹ô–V<\0sf8MPY>ˆŞ’2£T™d£Ã @`©¡\$ŸƒaXñ`9¡PÍS·H‘wMe€a’(ä.ipÃÖS\\Ğ“(¶	œ(î\nø·DWAâ'Ê¦dmI6\"ì¦JÂ7À.„	¡¤RáÕÀ\$NëbãÈ(»Ô¯®ıbfq‹•<ªœ\$i¾ÌÃ€a½]mBş¿P2°yĞõôÈÅ\"·ŒÁ´EUJ	Ä\0àQ±Q‘âóÀV¾@¸a=²É ô»Ã~-™ ÜIBL<óYf•G‘ê\$ÑLiÊD?Ğ¾›İ#¢ó<z^	³ç†\nÀn:BÁEúÏ9-…gg{ãÙöÀ\0ÜånBydT›3÷!…:\0ÆÕ¢«¨\nÅ>¤ÔÒ¥Ø!e±ú€„^¢zÈ(Uj—{(û\nD±7a¢jV¸@Ô¨}há”a`Rõæ‰Ğeè2Qü@›öa¼ÀÆ”àoyĞO\0\$Ä\$Ê@…Y‡í3h’G?¯Ä©HgJRÓ8cÓÀ§i-\"\0„ìQåA°LŒ0…+†ÄòØ\$€ê!f_\0›D\nP…h,H<J\\áÇ‰yê\rCÂ_Q‰¤j¢ÇÖ*˜™À¤SèùÂ#Ó&=ª– Ä`pL-3U_ˆ5	 ˆÍy;uzÎå¬ªızio“rJ®£„şÌTNÈS·N5Nå`H˜e ëı•@ N¨\0˜t˜—²;T|YoÖZö1¾Ò(eİf/ê+¢1Ô\0Sy¬¼%äSäuPoUpC¢’=Jˆ .¤´0”hµåv¸a2\nËŠ!Ö[9Á&o3{*ŞèøÙÀ1†y…c‘àÜ%‘*i5Tá0ì·¦ìVbí#úĞK-#\n¸dŠw’?LdsÎXZ)÷­\$HcÊM*=‘èiJ¥lYAõÂ5€rt2×+r}êà¹šiÍ®1¹Mö«v¾\r\0	fqìpeÊ¾äÕËˆ gÅïAÉT9°:ª#,TM*éX@„'+°\ni9\rf~ºcÖG€W\0P&cóæ…eKTe=D¶ÑÑ\$MƒÑ”—êÌ\0„V±„w¬ZŞ\n¥`j?I„=•û:Fk2ÅåpQ€A1°ûÌrBE¼HÂW2»¬d÷bí+ô>¥ãmÃYÑ©M£3<“ıŒÄf*ZcÕ´ÑäıhBşƒ¹vÏâ^3H\n'ø}Šª<nrªšDtPi¨*Š¶EÆÎr-Yeì¦*T7—„–íçƒ{mëğ&ÃôXd#Ãİv;,ÈX¨•åX,=•Œª'rÉ…­ér¿ZæH&Lõ\\/*Ç6\n€Ùe(´<.€ÔÎ1¡Æb2¯H0Ïc ÕÜûhG@¾-JHt1í{E'fº\$/\nëİd2ŸtëÁÄ@EfÀ~i—»MËOaµ_\rå_IÕÆ®uuŸÌ½\":£ô/5V‘ha‰CV¨NÂ3m:İ/Vr'û#-eWI°È~Ö¤èE}[‹ıhAÚt 5˜%¨%è-ÙV¡ü jËsXCûcÚÒÚÖÌ?U³™ÙE9«ZlSp‚]HfF‰±¥’I,„y™U7pZüõ|+¦,àrÊÛà¬VæSë±_¦”9Rü+ÖĞ_í²æf\"pã[NÙ6©vm\"1ê3ˆ•Öş[‚+(ˆ\r	ˆì%Älƒó%Sõ)=©UH\nš”h{´ı]åè\"`â…:âV¨·e¢À^É´r\"7Âi€Ã;GV`d¹-Î\\üó[•5}O·.\nq¦ò³1G[¨\$S0¹Úî6jZ½1oƒFĞ#t1€].é¶¥¹C½“LøÄî:5I2kKÉ·D}+¹:>ØUQ[êyŒ.%éú2\n×P-µàm|È‘Ş¦øä­`„³¢! S;­aÈ(Í¨€õ\0<GäKÈrY…¦Â\"ÁûC	š„„”»ì¦2­#=,zp8½Å³±Ç»€Ù“¥Ğ^YœÍ>JàAf*ÀH\${@¸^ØöĞË¿nd ¸]‰Åf¦¬®µ¬®v&ËjÜØÊ·‘év@üßYFt?aèœXvúwT#”)Z‘\"6“‰)¦Á,#yLí~ÆõÁˆ(sÓøgÃÀªE vû¨òT8oê%;Ä€ÉˆìYmcmlÇºşv\\oKo›,ßÉ²Øn+qæná1»àIP#p´ƒf”8Í`J[/íTMşïæ®ğ.àŒ¸\"qå«pÛ&®ÖD3ş\0… B«ñ‹NôŒsíŠ/Âl×Y<‰wÏ%Áüá5\nWEÁúpo*‘Ã¥q2€Ÿ	méª£¥™piÌ#BªKı‰§Sø:Âq\0¯Â;zœŒšœ,Ùt/aM—(@À`HŠf^ìïgEIyÅRq‚±`ù?\0!DpÛ€Ş~r:L&£¶ÂD-ï„ë…Ï£©?:Ÿpü£m\\ÅXaöX9\$¥Ü¶sX\"+â„;\$ºÄÀ©í[°{–ÂJQ»Ù3 ôÀĞ€³SWÎë3£ .kdKê\"×I¿pWøe˜€#( ,œd¥2EÓ¼°†Á˜ÜZØ<Z¿v¡	°\ns)âîÖã÷±+ïJ´p\"<	´ë½åu.x‰ œ²ôôJUŞK7w’lR@ _ZÈÅ@†GY!EèAª¤àÄ(”oDùIÌG{à9\0‰d©ø-Éú6‘lƒºF’¬@‘`7d¹rµ2-eh&{# jÁRäš¶v–Vd[\$x+ÎÕ^\0—	”C%å—*°rŠS2ŠŒ?%9Èxƒ@Ò@Úà½ƒYÀcoH)€ôÃªÇ\$x(ÉfIŒ«Œ‹Y´ó€'¬Z¹\r*òeAV9R¸	ÀZÊvÍãE0ª}idò¿ÈÚDï\"Ù[¡çN´HÀ1€¶REÄË9…g€ -XVrÖ©¬®u^´PLG‰Ì¹Î„€ràü˜„¤ \\'rŸsXí(D]€-ÌpKÀó™3å†„€mhÑÂ…@9åc-Y\0N`]h(°ÌfÄƒÊÄâ†›hf4¡/{»3U•¬Àeµ‘«}xBÂfÔz‹+qsrºlİæŸ7Ù~Íf`@^0ºGg4Ó_\"†vó /´Š\0q/\n@¾X€-O # ³©—üë\079¦Ï<ï3Ô=Lö2s8\0	É|¢•5…]eC)x-JMoÛ“ŒŞ%éL:Fk‚’bŠgcMpU@_ 9çÒ¹9°ˆèĞ¬EyÖƒ%´°w\ræœ€BÊÖk´*=èK*äqzŞ/•‚Ùä7EšWò,ªüšcd]Y&Ù»F˜ÆÀ4díSZ&“4\\GÔ”\$:3\n®jI	ÜS?œ€g\nàô{•\r\0Aâë	­=nó^ì{£\nqè\\{dmÑÚhÈôåÅƒ[”øæaP}’ÊZ¼UK¾áÈŸ—´¯ôñpí=¥¼g` {2bfni¬ØÊØI{­‘@Pà>pVwym¼ÆÊvµ5ØÔŠ Yœtä¤”’\rôºŸ‚«8lR®	Ë˜\nâ£X÷iÛ¶Û*Ü`t¶iœudì=P7å‰r:ÃÖZÌãªœrR„Ùº ­Æp5ƒ³zÙ—?ê¯Ó\rl‹¥|pÓˆ5—£˜Ls!GELQÖ¬l4Åf/v8¯LhØk±¶ıÑ(rV'†uÀmF\0øÆ*sˆÓ!`H[n‹â ËØpÀŞõ£…}ëÁ„Éî*0\r“ü9G,QYaØíã*üMİ¬(¿ö0Üt!4Ü3*Û‘Æ°Ôêó!„¸hO]q+İU·CY]™¦ŠõyÿÀ(+e…â6dĞOÜ,\0ƒ‘óh„„}Äl†ŠJ†6=Û*Î×<¢-–\0x°@ò·šö^c\nFÈèD! 2¹ï‡ç1ÌpŞîk¡ı\0è\nw³ƒ5Q¶G»¤r©µÅ?Û2©ÊN¢QñKwn.BD,8G<åv±…Û›\0nqd²èLİv½ y\0à•<±‘‰Ó9İš¬P<}¶˜\rµ@à÷â—Ëô²k²2»gú}•„Şá”£ì³@&÷;Uƒtê¦²€N NNOïGzH^–cÍ 1ºÉt0	Áà	ğK‚@¬­©qjæ¢Ë)F.|¼ËşV@º”’Á´©]pÒé3]R+ÎÇĞ¤’Æòa]Ú™½°š|R&úÃC_ãŠ‚'²’ßtP¨yš¤_¯gÁNhô2? 2êz\n—ß£kÃ1d»¤á@#%¨ì¡ˆLÕÚëÍ4@	_:æ˜C`’æÀ%H<10éìop9&Êe	óêB—§§h•á]lZø‘`2‰Óá\"˜™YsŠ€ÇôÌ{I¿Œ«-|c(¬õØl\rx@òGƒÄáLé ÃŠ¯¯sø‡|·\\Rú(Rß^é©:ºŞ=¡É³,®u´0rÚRtbğ#wqˆ2\"rÛE(˜	àP eŠCœ|iã<xÆJ+Ceuoİ£¸Şr^8,i¦é(P€†A~ğQ5 S\n˜Ø\0004P”IlØ=>7øë*5mì±3Mp^É ‘U%x30Ç\nç\$YÜÏ‡˜šŠµÁì'¸ìà]üXfä']>@ÚZº\nŠ|1á»ğM!˜ÁrP_ß1©Ã-ó\"‰fI‚Œ?„‹. ,)¢.YQaIDÙqn)@—|ÆzåóšH`Ş_&­¥ş:ê€O·¢/î)00AÖ›ø‚vÑ>&Ãá“„M9Ìî¿š+ï@ÀQ×%Ø!ª•è!‰@9Ğ6”ô¾œ6æ@¹¥Ì¥iÁìí	Cì1ÅÄ.¡xEkdbk:ˆúz|š´@ze÷8Kp^,PTEÍğeOsĞä7ñLÁü7d‚y›ÄğÜ&>†ÀNCHDŸ{\nä°ZÄ “-OV·Tj‰€¢­óşŞ,‹ˆ4ˆé™A—È?¬Ñ`¤[KƒO{¢{ YÃA¶\0¯„\ráÚœ¯Å°Ï±u«Pãr”¸:¦3†Êqü0ZÒ,ZbÍ_•„`,StXà1˜ÉP–U’¶Ô[Õ‚SAÚ=œ»²‹MÀÂã<oíT™ËÓÕÃ¦v\\@åÆp	ÌzÀÊÓµ„],LsNÚMXŞ`K(\0¤Xø`\n1`_«Ù\"™öÌ·’ ÑzPhû\0¡ÕÙ&* MÕ[?Ù™WÅ—íP“Ò¨Ş­õšJ±ÓÕ¡ØÁ;­Aş,PuÕöXĞ<=Œª\n’&\r0 3ó\ra!ï‘Ş¦fAàš„\$c«ÃX>@oÀ!5šøUÍ'©æ±É4=üë+»»£ Ï?¯!ñëße]£Ú £‘íºßÕ–M)ªnñ·?¯œíV‘;ìxãÆ™-À9@TÅl•â>¦x¡¡˜àaŞÓ\rÄB#wíbUšx+>ìtõŞ-U‹wÀÂŞ«éØ²ş,ÜÍûT7~ñøà>:í[ü}ÚÿwgÈj¸îîˆTDs\0¥¿“Ù9IûX[¾­>=À!=Ëq<)â'7*ŒŠ¹ŞNÿÃËä!ô¬İŸfô”¼\$\"¶7Áéé'b–g¿È@úüÈŸf÷;Í*=·ÀMÃMxoN!ßKL†¼t;`_¢½PË\n\\½\"°sÄ®¯o	0¸¤{ù!\0ÄÏnÏú¨¶~¯î·ªFeë>ã‰QŒı!\0Şæs°!’ ·„ĞöáB\r¸}l;Œ¤\"§QZ´VvÅ‡¯ü\$&_ŒºVß}€°+ƒ]Á` @€‹ì³!ÓÔÁĞö[@^¼€V´Ğ\rÕW.@ígÆŸ€Û2•4\\ÏÃ¦wµÎÚÑ•¶İÆ+¹¿à\"Û	\\©DòŸKZşLËSf™Ø†	”2à#\0¶öõr¸J­õ7T§…OÑ?3°Á)_ºˆÏtí½†u¾ü_\0êÀ‡vÜß‚A×àìŒØàK°=…Â¯“’øˆM°Ëoğ€…çá`tùãáÀÏ†_ŠKqVŠùböÿ˜sF	Ÿ3gÍFÈlÄ|êã£ÚIú3Ï	„'Â¿%.x¬\"4};!6„gÅ>Í¤°7q„ LúçÃ­\$«\\ÁÅ,LÅÅ–èt—rÃ\nÆ	-TşŞ,¸}ËwÅş×Ş~ö_ê¥óX\" HÚú:ÍÛAb6* lHèÜSA¯l¾dh–Ù%5H/|	’{n!F¢ƒÌÙS‚±!´Qu•Án¸pÄ¾Æ Ğu»›ó,šÂâ©¨SŞ7A—Ï@Ïò\"º|Ù–x.Œ•{İW/áM+ø‹)ş2<Ãä¤³ùn×e§ÓóIïèÎ·úsïş¨÷±÷Ó€#‹ùßß`;ü:¯ğÆüjšüàÄº9?ëüûIplÎ^¾\nl1<i\r7Zù3ÌBŸZÃÚq,åt»³nèŞSè5B!`,©7£•|‰Rÿ¾{÷j×6@Â|AV9f£3UÀ/»ò,Ï÷À&Fó¦æÃ.îFpåÆÌN¬€úF\\öÁKàÁï¾20q‰	§•qê´£K(T™Šˆ¥µ¢?ªråşü ]è™\nüÉ‰ïÍ¿Œ¹œŒ?TÿªÙ¯»¶ØÂö„ˆ2<ğoÔó÷¦F6‡0íã{Ÿ„}‰R *¤îŠ‚R({À‡Ê ö*B¡P@Ñ˜Ìğ5„Ï°ÆkÌ?\nÚ¹t,äGĞ£!¢œ\$«¥Èˆ8¨jcş¯‰¹ÌWR·hèpÀ!ÈcK!€n¿Ê‰-¢Zé›ä°5êR¸o©…\0\nş\"Û…@e:<¬N)¶Ú€]‚	Å09G­˜FX!e\nJàÀ&/I\0ê;{goà0n†¦›\0\00002ÔğŠf“‰\"¾ìŸ0W“(¨;(h¦Ú¿t@ë¼›‹,Ps‹ï@±ìÃ°*æ¢ıJQŒ-2Q&z	ï=„B*Ÿ¸?Ğn—4¡HÓXƒÙq¹ğ~¾OJ§ïs÷BwÇÍ)œA“X8h`›¢y	 \nı4àÙ#µÀ7/Š‡â‚Âğ—4C#!èI€€0p£KNÅU•ZŸ¨n ˆğÀf»šÉ	»±À-€dÀ³åCfœ:ğbS‚sÀ•ë\0æ³ˆñª”¸‚Î°0¦ò‰¢á4À°=jXÄ(Aè„˜ôğ]/P\0êõAãm¨™¬ß!\0003±BÈ%Û­P³6~ñÀL\\ˆ¾Tl&˜ƒÏPÎ`&ò3É“ ></€¾è‚d†™!ôaä0¦YAhûB¦š˜<ˆ \rî¢z»F‡L¯\"d+Èlræo®0×h`ú¿™Rà\røAÊx:<ÄàĞ×\0~ì;½.Ä e \"¦@Øì¸fÇ;/	ùL\"©Œœö0BÌB{	ü¥ÎóˆöÀ˜ò¿Z#-ù¢@8R\$Pè	B¿\"#Kï\"8ŠC«#Š¼¿¡‹àÏ®Eúâ‹Ö\"Vd\\ã0€çÁb÷ÃÆ7©ÏÛÃÎ»Ï”›dÀ(¢,¡CÕëÍŠºøL64Hü;ñ\$=š¨#Î†^h \0ºdÈÌ†iT@-Œ¡Şi˜ş0\0P#@’‚CÔô=Q5ìš¥íeÁß¸Å…	Ã¾¿ó¨ŒHC,ÔB‘á<>pú˜hÅB‘‘\n8RÅ3_ª¡y2….m½€j¸€!”äÈWğûA–ÉóaæÛÃöØ™·ğÿAåc0‰ÀH\n”À¶ÀP	LÄtØÊ%à<wù=%.»´š“ÉI\"”BKx˜ï©ÂÇ¾9Zu±*Òÿ›XõÄ«\n:-Y;\\C€ÌD=¢4q;;v|@DÌòÜ	&Ä\n€æEN?VûXğK TÁ¹)F^±€tHÃnB@Pù^lJ9¨¦«â%¨E@Œø`ÛÏãE,bY4j½®:oàºáXşb›ó°\$%¯+œòÙ/û‡»\nè f >×)n]Ø\nh×£8,(Ğ‰Üı3ç~Á#\r¦+¿ÿ ;ÀDT@—ğ˜í\0\r°T9ğ™XQàÿDÄA@/Ä\\H¼nb™°É¿ñŒ:HŸ¢BÜ §d—F*p¦b“„ãÑÁH	òş°jD4EŒ‹ÄY\r°Ã8¡Ñğjò¬Î•j}ŠôÅ®ºc=?ëCûØ€àL\\\$Ã¢ı‘Oq}C¨ıÂj¢Ÿs¡û\"¼D‰b\n:ÀŞ€œS'õ™ÜH±#«ìB@—\$…‚“4S09\0çaö#¤‡´BDT`¿ÆˆìhºFW±§‡A(M£ÆjeùcêràpHe\0„´PÀ5cƒ¶Š«ÿ!Õ…ÔÃ\nºÄÚš\rP•Á·‚Ø\"Z—8§\r\$ã>Û»~BEÒ¿\\0ÄU#¹CmFü(D \0m\rÂˆo°¾:nÒil@¶A1	J™àÔ+ÍkæL“HAWÎ¦°	{1¨b2ğ:iO¯ ˜|Ô5‰3Ììte¦”IûE\\«\rav 6¦¾¤t‰ÖÇL·°åqÚµ¸0×Dê«5`¤šœš¶Ê´BbÜ¡ªa?ÒêÀ²ñİ™P8Sw¨Ùºî\$ğÇ. q@‚`1™<qŞƒ²*àj…n§VšTæÃ“Œ]í•İ»f“Ÿö›Y9†X;¶LèúQ@òÔb~¤¾Äo”‘îÇ`;P\0ŠôàJäC„£¸à‚jÑÏ³I‘ÚÇÌP±âGún°úQË½lmâ<… 1'’lK„b°HÔÀoÚ 0ô\$ÒƒBã-àƒ€ÆšØ 6&Æ¨˜€åÈì‡#!ˆg!´áºÄA ´zGşX\\ ¸\0¾«”!lÈD6Èz’£¼||f³‚b„‡\"CH«\"\$¬S\0šÑà”ÇšP	H8â/ÈªCğ- €jpÀ\0k\"*g±íH7ä‰H=3‘!12'È”:;¤ç=Ï\"à0	mƒûÊf¨=’ÑI3´ ×È+†ÃÃBÙ’Ö?êúDo\0óHŸœ‘Œs“œè`Á0\r8'È%òGBÌx2\n\r>ì¤'äÆ…¢‹f÷´öH¨†6:ÓeÂ1F.»<c\"\"É&…Sè~0~¢S§(rÆl7Ši«È\$#”Æ´'`Æ?å¬kLò™=Ü–Ev±¨©øôŸ„BÇjğ¨.rN ¢,©\$\nµ¢ŠC€²†IÈ_zòªIª’É¹'l_òwÀŒ4H†DëòCSÇj‰ª\n*õ=¬ôÂ¼C 1à*\0è1\0006+£\nÑÃ­IÀ÷~\0®;Ô¸€3&˜CÉ€Q!I_áïµ3\r€†¼³Ò;S@´\0Ï€+ˆƒØOåïÉ’t\0Š‹LZq,ï»ªxŒÄ=Ä¼`n™*\\´ÅDR+Ô0	ú…2n…\$ÃŒvô'Äô½Ì<˜…‘‹=Yà³Úóhé2¡\n\rÜ'±H!€˜KÑ6)³)›²p\$Í)h)ÇF'8s´¥İC”2êàš„lş¤PIş|–ÒG¡¢hTAşÉ\"‹óøÌ2®*ĞI‚İIˆ¦`I¢­ôiºÁy.÷ÜğÖ€VËËSÎë”Âìø{NÏ8ÈSÂ	»Œ÷4³#Ô²ğ<ÌA7:9_€¼²;—,ëÿ-‰_Å€¹-d]ŠBËpÈP’Úm-!ˆñzÉè®Ä`{‹B)¹‚Q~ÉÜ*|`dt\\x`]QµS\$+!{¶l Øˆ(g/¹		C¦¹A§µ\"J@èà·ÉÉø\$\$üÓ¹Ê71©d‰®`KÄF²8\"Œ’¸¸`…òé¶]Sµ¬‹ØÍš]DYK¶¡ûµƒ19/[Òÿ5\n;á6Ü­èw>-d¾cˆÌ+	¿ÈM/üŸª	(>tm³Jºnql†1@;N>(é²™Í¼ìrKn '#ààŞhö<jëÔq‹•…u\$¹}çe\0O1€báï¸”BØ€ì…	1ÈÇ¤£\$cêó#Ì:¹Ó&\0ÜÊû~ë–H¤NtËÓ*u\$!pÒC\rĞ½»S/C-%»fqºõ2ôUæı£6`Á‡ŠÁ\0Êaü_/¿ÆN²\\iÇÉZNOhLúÔYOÁï,Š!ŠtC¸Aèmb'œh:ÀˆÌ!0âDâ/©³#yA%šcpÎ=£…mªø°i ×\nÌFãß/ã**ˆ\"]ÅPß„Â¯Ë2TÕà³@t¢i¬“\rA/pÓ-f¬Ö¢\\LC29ÄI‘D‡XnS“­0”“Mˆ>«äVŠO‹‡Ã—‡°QÛ‰¯Ğ8 \$*K\n@*è]zû»ö’KD\0ÇYÀ\"äeŠöJìëÄ@2}t’‹Q@01ÁØìL°ÁèFòk%º¿ĞLš–ä“àPhİ¥jh´°„\$óÁP¢X]QOóx~’¿9Â\r”Üs‹\r<ÎåûC³3Ú#“C¢€‰F¥6JZ)«M(FD(&.6Üë¤f»Öm	„f4ËPdÁ_e>Ê´X²¦>cÄ7Qşµ9Q\"S0™ƒ4k^H¤N*½ãŒX\$nNqIr¸Ùâ@ÎI(¬Ï“Ìù\"'Ó?Õ9i¥0ÈM\$Š|qÇ×ºã9¸3ï:-Œñ´Ó g-i^ÎÖ	d¼B¼™6ÂÓ,D1:Sép º„S¼ŞÓœ‘¦T·n©Nï-ìï@9ÎøËÁÚ¢]@Î™4J(K(IÏ:Œ=J‡,{S­O*ŒXŠáac8‚.Äë39Æ\",ò/Š<®s´õA±A0ØT˜D”bÔ;Á4î-ùÖ€Ù\0NĞ*.¡> ¸½ü¿Ô\$.¹5XVÄİs²Í/´•êÎÄÿ/ËÇîó§ZëTPîÈ:‰|•µ<:0lÌ‹0‡*n¦“¼‰Vs™ÓÜÄô§z£.‚ y&èà¥¼Ä-œüò·':õkÙ+ĞOJ>3µ“ÔÍ=¬õ“\0™1jûoÕO\"`üöeÀÏô¼Ë~I‚¿Y‹„öEêvQ‰uÄ|şL¼0Re<\0(¦«:2,†öKz#>Æ0[`\0’p€\"€°ÇğÓ”@î¼Á¶ãLUJZsÀÎ¼ÄWÍ;DCã¦¤ûÂtià«ı˜~eä˜jÎi>[®\0ÙO>>\"°OÄdîÑÅN};Â¦9dÄò“¿Î‹B3Á‘ÜL^³µ@ÛÉÓ«<b´öe½P&À\n‘/<DF¬šÁ<dÓÇ3­C”2™9\nŞ¥È“šÌsSËË*«Q³ÍNÈb‰è \$3:z­³ñEèby‰4\$¼Ü¹˜/„Üä¡ô×0ä)ŒJºÜò5r×œ<ì?—v\"(=¦0ş:J±Íÿ§›º²IÂ+(ˆïs%:DÜ„!‰ÊQq6iÚ º¼í0ÉCÇ€LêñràÌ•F]ªÛ:ÍXò³%\$æà‚ŒF¤L¦WÑFİ§@	cÈÉf¼Ñ×˜äà¸Tıtp@ÛFuÀ<Ñà%4s£ÜËñäÌ:ğ¬BÑB´†ˆ¸«ˆçH±Gn€ÑÛõ\n«0´ÀB¥­æ“N×À¡´‡Bp’g¤‚®Xb¥ \0pëqïÔîÔŸ§ˆ€	\0(ApÚô	®M«’¿c&É:Ä»„O=ª3KÚè¯-ıU&s¨„€Ù¯À2æ¯ÛQhğøq±Ù\$²tÂĞ¬” ÉJºŒŠ£…(ÎMa™ì_›ô¡°­B4:@İëeÇ>…îE¡qd±r/7é”\0Û7&õç1 .Âäë¨Ä P*˜».ÉÉ–œ„ÉE×<8tQ\n.ÇÑFH\n”®ƒ1Fdœså]L(h”¯S/\\@„'=Xk¤•%\$˜¯ö½rîIÕÂ	Z]u3o]´õêºnK\røö>ò'Ì”¦ÄÉÓcÈúš°ç #5=Lú–ãR‚H°@B-‚òÀ/ <±LñË±bÎ¹ÁZ†Á*!›ŒW1`ÅÃ1¼Û§«Öâ‹¥ôš=N8'©<xòîFKjI¶ŠĞ¹é ‡S™ü\"ÚÀ¤Î’y¡`¢°,Ò³€è¨Ú¡`ÉíO`LÀ³\0²\\Õ>%ê1Ÿ±„2†Ğ!4èÌ\\jb  S²GŒ^ôî(§MÌ¨cÆ:æd„‚:Pù(TüsOqsT\nRô'';\$¥!Ÿö€éOØ@²RnVåD5B7P=‚ß¥Bœ¼à„Ûqµ#Öˆ¶êCöŒ*Ã!ª1 { b[¥a0ÙSB)›_a]¥w€ÈW‰qÈğÍJiFúˆ*\\¡oŠQÓRšwõ+i\0æ–\nÕ’#Å©¼B¡üğ0›Ù2# £„™\n)´ Kid¨AôéPû^FB¨Õ‘Cè\0b hª•p&‰9µ/3¬ño\0AÔh±3ÊQ­eG­¸ÂİN59°TmBà:TÿĞ‹p>	'Ğ€3;0-S*„Uy¾«ÊÕ2 mS5?ˆö*-UöQ†Jˆ%\"›R¤_ª‚ˆEOÂãU`Ê€uLÃ±Ø¢²A<Sz”àeTÕA2-T­UUd¬&^‚…5W€ÚÈXX5JÕf¿´8«–›_á~\"——±UİXU_U¯?\\OÅ7Ô^øªÕ€40È×•ÜWƒ!BÙÕ÷0Á~U,H5FKTÌ°)@62ôü¶XUß/@ÄuMƒ{ ¦öTê´-OWÓp1;@UíRYytÿTíQ]D¨.o­ReÉU*^ãVÇ@U«E­YpŞÓáP+HÃÀ3UnUmVıWpŠz¹½SŠƒ‡'\ra4şV)mWì‹4\0È¸´%ø\n]UXşUˆ'Umhs²¡Yròµ‹VsTğl‡@O‹X[\0UsU±Z N\"TœÏ.5¬:MB£ÁZEYU¬Y-lµ¨ÔGXµmr~–g+¹\0îÔ|b­ÁNÁÅ*¹î\n@T£Ô ’Ã£/ ˆt˜ıÕ4ÖË4qˆ~^,˜pp¢œmQ5E\0TUSÀñ\rÍO|B ÀÔñ\n¤Bc,\rP›£C¤’,Ç¹d¬¥ }Mœ6\n„Wê=Z-™Âb=€t\$%X‰ˆ%\"HM,¸Si0¢Ù×r;Ğ¼UŞpÁY‰ú…@¬(T_'¬©­M·È²µ`Â?&°‚¢Ç©Lz¬S1LM8W¾3:Ò€{|*Iß´ê,è˜Aê§î&5{F7§„õz³\"Ùµ™ìÄÔ\0BÄÀËÏ	GT]EpDSnkï'‚L@ûÈ	.L¸Å2åÔ‘â/`¿À¨\0y0ø¬w))µæ\n„*ñ˜ë¡âîú«B\nX`\0+%ĞÉêW8#”²œÆüı:U¼¢º±Šë¨&rÕUa¡Yc£á5¢ø \$cî—MÆüq&\nÖşImÿ•Ô}QägD­Ñ€os4!y£ılv\nè»ÉIÀØaÄ—\$Àe–¢ˆñdß\0>óWo¼˜ôûÊÂàd£Pí]µ”(¶1»8”Ë`¹¾ó2x„õê˜tGT@‡Y)ì(aZA3’0K „	ªÆëägÅÓ8Š\n:M·<Aãb0ŠDP\r•ˆ&\nà!/^è(.“L‡¦E¡\n0)õ?‡KYMhÏ\0@¡Kñ¶Ö2<•’@‹Œ©¡d¶HÅû[E’‹Ù,)\r”úgdàƒõUÙAa° aéÙKO’¡¡‡µe%–R¡Y›eMÖiUÇes\0PæÙqI,Í ØÇ+ç¥? Qyu¶®aı…/Ç”ıtvØi¥Šì\r\nù+v\$†Ì«€\"”Ë¿zc0yX­gr(‚ÍØ3Q¼BéÒ\"öL¶oXREÍ hÉ-c«t¢ìXÍ3¿«˜Aâ\r ");
} elseif ($_GET["file"] == "jush.js") {
	header("Content-Type: text/javascript; charset=utf-8");
	echo lzw_decompress("");
} elseif ($_GET["file"] == "logo.png") {
	header("Content-Type: image/png");
	echo "‰PNG\r\n\n\0\0\0\rIHDR\0\0\09\0\0\09\0\0\0~6¶\0\0\0000PLTE\0\0\0ƒ—­+NvYt“s‰£®¾´¾ÌÈÒÚü‘üsuüIJ÷ÓÔü/.üü¯±úüúC¥×\0\0\0tRNS\0@æØf\0\0\0	pHYs\0\0\0\0\0šœ\0\0´IDAT8Õ”ÍNÂ@ÇûEáìlÏ¶õ¤p6ˆG.\$=£¥Ç>á	w5r}‚z7²>€‘På#\$Œ³K¡j«7üİ¶¿ÌÎÌ?4m•„ˆÑ÷t&î~À3!0“0Šš^„½Af0Ş\"å½í,Êğ* ç4¼Œâo¥Eè³è×X(*YÓó¼¸	6	ïPcOW¢ÉÎÜŠm’¬rƒ0Ã~/ áL¨\rXj#ÖmÊÁújÀC€]G¦mæ\0¶}ŞË¬ß‘u¼A9ÀX£\nÔØ8¼V±YÄ+ÇD#¨iqŞnKQ8Jà1Q6²æY0§`•ŸP³bQ\\h”~>ó:pSÉ€£¦¼¢ØóGEõQ=îIÏ{’*Ÿ3ë2£7÷\neÊLèBŠ~Ğ/R(\$°)Êç‹ —ÁHQn€i•6J¶	<×-.–wÇÉªjêVm«êüm¿?SŞH ›vÃÌûñÆ©§İ\0àÖ^Õq«¶)ª—Û]÷‹U¹92Ñ,;ÿÇî'pøµ£!XËƒäÚÜÿLñD.»tÃ¦—ı/wÃÓäìR÷	w­dÓÖr2ïÆ¤ª4[=½E5÷S+ñ—c\0\0\0\0IEND®B`‚";
}
exit;

}

if ($_GET["script"] == "version") {
	$filename = get_temp_dir() . "/adminer.version";
	@unlink($filename); // it may not be writable by us, @ - it may not exist
	$fp = file_open_lock($filename);
	if ($fp) {
		file_write_unlock($fp, serialize(array("signature" => $_POST["signature"], "version" => $_POST["version"])));
	}
	exit;
}

// Adminer doesn't use any global variables; they used to be declared here

if (!$_SERVER["REQUEST_URI"]) { // IIS 5 compatibility
	$_SERVER["REQUEST_URI"] = $_SERVER["ORIG_PATH_INFO"];
}
if (!strpos($_SERVER["REQUEST_URI"], '?') && $_SERVER["QUERY_STRING"] != "") { // IIS 7 compatibility
	$_SERVER["REQUEST_URI"] .= "?$_SERVER[QUERY_STRING]";
}
if ($_SERVER["HTTP_X_FORWARDED_PREFIX"]) {
	$_SERVER["REQUEST_URI"] = $_SERVER["HTTP_X_FORWARDED_PREFIX"] . $_SERVER["REQUEST_URI"];
}
define('Adminer\HTTPS', ($_SERVER["HTTPS"] && strcasecmp($_SERVER["HTTPS"], "off")) || ini_bool("session.cookie_secure")); // session.cookie_secure could be set on HTTP if we are behind a reverse proxy

@ini_set("session.use_trans_sid", '0'); // protect links in export, @ - may be disabled
if (!defined("SID")) {
	session_cache_limiter(""); // to allow restarting session
	session_name("adminer_sid"); // use specific session name to get own namespace
	session_set_cookie_params(0, preg_replace('~\?.*~', '', $_SERVER["REQUEST_URI"]), "", HTTPS, true); // ini_set() may be disabled
	session_start();
}

// disable magic quotes to be able to use database escaping function
remove_slashes(array(&$_GET, &$_POST, &$_COOKIE), $filter);
if (function_exists("get_magic_quotes_runtime") && get_magic_quotes_runtime()) {
	set_magic_quotes_runtime(false);
}
@set_time_limit(0); // @ - can be disabled
@ini_set("precision", '15'); // @ - can be disabled, 15 - internal PHP precision

?>
<?php
/** Translate string
* @param literal-string $idf
* @param float|string $number
*/
function lang($idf, $number = null) {
	if (is_string($idf)) { // compiled version uses numbers, string comes from a plugin
		// English translation is closest to the original identifiers //! pluralized translations are not found
		$pos = array_search($idf, get_translations("en")); //! this should be cached
		if ($pos !== false) {
			$idf = $pos;
		}
	}
	$args = func_get_args();
	// this is matched by compile.php
	$args[0] = Lang::$translations[$idf] ?: $idf;
	return call_user_func_array('Adminer\lang_format', $args);
}

/** Format translation, usable also by plugins
* @param string|list<string> $translation
* @param float|string $number
*/
function lang_format($translation, $number = null): string {
	if (is_array($translation)) {
		// this is matched by compile.php
		$pos = ($number == 1 ? 0
			: (LANG == 'cs' || LANG == 'sk' ? ($number && $number < 5 ? 1 : 2) // different forms for 1, 2-4, other
			: (LANG == 'fr' ? (!$number ? 0 : 1) // different forms for 0-1, other
			: (LANG == 'pl' ? ($number % 10 > 1 && $number % 10 < 5 && $number / 10 % 10 != 1 ? 1 : 2) // different forms for 1, 2-4 except 12-14, other
			: (LANG == 'sl' ? ($number % 100 == 1 ? 0 : ($number % 100 == 2 ? 1 : ($number % 100 == 3 || $number % 100 == 4 ? 2 : 3))) // different forms for 1, 2, 3-4, other
			: (LANG == 'lt' ? ($number % 10 == 1 && $number % 100 != 11 ? 0 : ($number % 10 > 1 && $number / 10 % 10 != 1 ? 1 : 2)) // different forms for 1, 12-19, other
			: (LANG == 'lv' ? ($number % 10 == 1 && $number % 100 != 11 ? 0 : ($number ? 1 : 2)) // different forms for 1 except 11, other, 0
			: (in_array(LANG, array('bs', 'ru', 'sr', 'uk')) ? ($number % 10 == 1 && $number % 100 != 11 ? 0 : ($number % 10 > 1 && $number % 10 < 5 && $number / 10 % 10 != 1 ? 1 : 2)) // different forms for 1 except 11, 2-4 except 12-14, other
			: 1)))))))) // different forms for 1, other
		; // http://www.gnu.org/software/gettext/manual/html_node/Plural-forms.html
		$translation = $translation[$pos];
	}
	$translation = str_replace("'", 'â€™', $translation); // translations can contain HTML or be used in optionlist (we couldn't escape them here) but they can also be used e.g. in title='' //! escape plaintext translations
	$args = func_get_args();
	array_shift($args);
	$format = str_replace("%d", "%s", $translation);
	if ($format != $translation) {
		$args[0] = format_number($number);
	}
	return vsprintf($format, $args);
}

// this is matched by compile.php
// not used in a single language version from here

/** Get available languages
* @return string[]
*/
function langs(): array {
	return array(
		'en' => 'English', // Jakub VrÃ¡na - https://www.vrana.cz
		'ar' => 'Ø§Ù„Ø¹Ø±Ø¨ÙŠØ©', // Y.M Amine - Algeria - nbr7@live.fr
		'bg' => 'Ğ‘ÑŠĞ»Ğ³Ğ°Ñ€ÑĞºĞ¸', // Deyan Delchev
		'bn' => 'à¦¬à¦¾à¦‚à¦²à¦¾', // Dipak Kumar - dipak.ndc@gmail.com, Hossain Ahmed Saiman - hossain.ahmed@altscope.com
		'bs' => 'Bosanski', // Emir Kurtovic
		'ca' => 'CatalÃ ', // Joan Llosas
		'cs' => 'ÄŒeÅ¡tina', // Jakub VrÃ¡na - https://www.vrana.cz
		'da' => 'Dansk', // Jarne W. Beutnagel - jarne@beutnagel.dk
		'de' => 'Deutsch', // Klemens HÃ¤ckel - http://clickdimension.wordpress.com
		'el' => 'Î•Î»Î»Î·Î½Î¹ÎºÎ¬', // Dimitrios T. Tanis - jtanis@tanisfood.gr
		'es' => 'EspaÃ±ol', // Klemens HÃ¤ckel - http://clickdimension.wordpress.com
		'et' => 'Eesti', // Priit Kallas
		'fa' => 'ÙØ§Ø±Ø³ÛŒ', // mojtaba barghbani - Iran - mbarghbani@gmail.com, Nima Amini - http://nimlog.com
		'fi' => 'Suomi', // Finnish - Kari Eveli - http://www.lexitec.fi/
		'fr' => 'FranÃ§ais', // Francis GagnÃ©, AurÃ©lien Royer
		'gl' => 'Galego', // Eduardo Penabad Ramos
		'he' => '×¢×‘×¨×™×ª', // Binyamin Yawitz - https://stuff-group.com/
		'hi' => 'à¤¹à¤¿à¤¨à¥à¤¦à¥€', // Joshi yogesh
		'hu' => 'Magyar', // Borsos SzilÃ¡rd (Borsosfi) - http://www.borsosfi.hu, info@borsosfi.hu
		'id' => 'Bahasa Indonesia', // Ivan Lanin - http://ivan.lanin.org
		'it' => 'Italiano', // Alessandro Fiorotto, Paolo Asperti
		'ja' => 'æ—¥æœ¬èª', // Hitoshi Ozawa - http://sourceforge.jp/projects/oss-ja-jpn/releases/
		'ka' => 'áƒ¥áƒáƒ áƒ—áƒ£áƒšáƒ˜', // Saba Khmaladze skhmaladze@uglt.org
		'ko' => 'í•œêµ­ì–´', // dalli - skcha67@gmail.com
		'lt' => 'LietuviÅ³', // Paulius LeÅ¡Äinskas - http://www.lescinskas.lt
		'lv' => 'LatvieÅ¡u', // Kristaps LediÅ†Å¡ - https://krysits.com
		'ms' => 'Bahasa Melayu', // Pisyek
		'nl' => 'Nederlands', // Maarten Balliauw - http://blog.maartenballiauw.be
		'no' => 'Norsk', // Iver Odin Kvello, mupublishing.com
		'pl' => 'Polski', // RadosÅ‚aw Kowalewski - http://srsbiz.pl/
		'pt' => 'PortuguÃªs', // AndrÃ© Dias
		'pt-br' => 'PortuguÃªs (Brazil)', // Gian Live - gian@live.com, Davi Alexandre davi@davialexandre.com.br, RobertoPC - http://www.robertopc.com.br
		'ro' => 'Limba RomÃ¢nÄƒ', // .nick .messing - dot.nick.dot.messing@gmail.com
		'ru' => 'Ğ ÑƒÑÑĞºĞ¸Ğ¹', // Maksim Izmaylov; Andre Polykanine - https://github.com/Oire/
		'sk' => 'SlovenÄina', // Ivan Suchy - http://www.ivansuchy.com, Juraj Krivda - http://www.jstudio.cz
		'sl' => 'Slovenski', // Matej Ferlan - www.itdinamik.com, matej.ferlan@itdinamik.com
		'sr' => 'Ğ¡Ñ€Ğ¿ÑĞºĞ¸', // Nikola RadovanoviÄ‡ - cobisimo@gmail.com
		'sv' => 'Svenska', // rasmusolle - https://github.com/rasmusolle
		'ta' => 'à®¤â€Œà®®à®¿à®´à¯', // G. Sampath Kumar, Chennai, India, sampathkumar11@gmail.com
		'th' => 'à¸ à¸²à¸©à¸²à¹„à¸—à¸¢', // Panya Saraphi, elect.tu@gmail.com - http://www.opencart2u.com/
		'tr' => 'TÃ¼rkÃ§e', // Bilgehan Korkmaz - turktron.com
		'uk' => 'Ğ£ĞºÑ€Ğ°Ñ—Ğ½ÑÑŒĞºĞ°', // Valerii Kryzhov
		'uz' => 'OÊ»zbekcha', // Junaydullaev Inoyatullokhon - https://av.uz/
		'vi' => 'Tiáº¿ng Viá»‡t', // Giang Manh @ manhgd google mail
		'zh' => 'ç®€ä½“ä¸­æ–‡', // Mr. Lodar, vea - urn2.net - vea.urn2@gmail.com
		'zh-tw' => 'ç¹é«”ä¸­æ–‡', // http://tzangms.com
	);
}

function switch_lang(): void {
	echo "<form action='' method='post'>\n<div id='lang'>";
	echo "<label>" . lang(19) . ": " . html_select("lang", langs(), LANG, "this.form.submit();") . "</label>";
	echo " <input type='submit' value='" . lang(20) . "' class='hidden'>\n";
	echo input_token();
	echo "</div>\n</form>\n";
}

if (isset($_POST["lang"]) && verify_token()) { // $error not yet available
	cookie("adminer_lang", $_POST["lang"]);
	$_SESSION["lang"] = $_POST["lang"]; // cookies may be disabled
	redirect(remove_from_uri());
}

$LANG = "en";
if (idx(langs(), $_COOKIE["adminer_lang"])) {
	cookie("adminer_lang", $_COOKIE["adminer_lang"]);
	$LANG = $_COOKIE["adminer_lang"];
} elseif (idx(langs(), $_SESSION["lang"])) {
	$LANG = $_SESSION["lang"];
} else {
	$accept_language = array();
	preg_match_all('~([-a-z]+)(;q=([0-9.]+))?~', str_replace("_", "-", strtolower($_SERVER["HTTP_ACCEPT_LANGUAGE"])), $matches, PREG_SET_ORDER);
	foreach ($matches as $match) {
		$accept_language[$match[1]] = (isset($match[3]) ? $match[3] : 1);
	}
	arsort($accept_language);
	foreach ($accept_language as $key => $q) {
		if (idx(langs(), $key)) {
			$LANG = $key;
			break;
		}
		$key = preg_replace('~-.*~', '', $key);
		if (!isset($accept_language[$key]) && idx(langs(), $key)) {
			$LANG = $key;
			break;
		}
	}
}

define('Adminer\LANG', $LANG);

class Lang {
	/** @var array<literal-string, string|list<string>> */ static array $translations;
}

Lang::$translations = (array) $_SESSION["translations"];
if ($_SESSION["translations_version"] != LANG . 1793034228) {
	Lang::$translations = array();
	$_SESSION["translations_version"] = LANG . 1793034228;
}
if (!Lang::$translations) {
	Lang::$translations = get_translations(LANG);
	$_SESSION["translations"] = Lang::$translations;
}

function get_translations($lang) {
	switch ($lang) {
		case "en": $compressed = "%ÌÂ˜(ªn0˜†QĞŞ :œ\r†ó	@a0±p(ša<M§Sl\\Ù;™bÑ¨\\Òz†Nb)Ì…#Fá†Cy–fn7Y	Ìé†Ìh5\rÇ˜1ÌÊr†NàQå<›Î°C­|~\n7œ&sL Ø\n'CÎ˜YÎ:E2N€¢Iº¬r½ÜD#yŞì\n,Ø„ƒ	Ú@-GiÑ}\r‡ÄL†¤0èh™Cn†XéOei±ÑstXÆo7-§Xdªõ©Óë\"ÖÛıİD½ê­¦pQËÎ‚‰†qœêaËUus]\0în¡œ°‡(é9	0Õ„Ì½„sˆœ-4#‡„æw´™#¥_†uñl!†øj<3«ğÒØ&iªp(j(èÃ‰É Ä« ®ó:İ!©P)‹Sš‚ˆKhÂ9+€Ê:>Öã(Ş6ÄqR<¨Ã(ÚÔªìpäéHDX\ntJ28®øÄû9CzØ7GŠ¸Úæ­ˆ@‰ÈêèÈ6­ª»Æ§ê\nÈ8=L.1Œiğæá¢ï„ûºô4,J0öo{ââ04+ã0z\r è8aĞ^ô(\\ŠÊû¸´Œá|šÎä2áj\r«Jb7ËL–Ù6à^0‡Í+2Œj6¹µ3`î‚C#­R²µØÎ«šZÖò³(2ñ^½F@P¯Î\n¢ÃòÎ6`Ag3¨(†7‰\$*+ME®6ÅŠº:¡Áú1«÷\nöãÃë[„°ÃlÂõ=RÃ¨İTÀkòº3ŒêøÎÎ_±¤>1\0S˜<ãB¯½`PÈŸL-k†å\$M¸¨àIòhÎÏ«·ãa|]ãcE] ƒ˜ÔŠ\"`@×Üd€7«r@æÓ«µê±U¼\n¶s\\e8t–jû8†xDd0È5ÔÑ¤èZ` É²ªà¥6Ê¨(¦2-¥ö®¬sb‚‰#lº½ˆ£ÆÏ¢hĞt…¸¢S¥hj²{¦¡F£N£\r.¯‹+°æ\"îĞÂ<ÔU\";;Rö½8µÖœH|š&ko(î¦M(-*”o<îòàI³‰‰”Vñ»±ÃïØÌ3\r’¯Q#M P¨7¡òXÜ<¢õe0Î#5ß'ÈÍäéø€ÃËrÖ•r4€OwŞá~Ñ0L^6M(yHl@‹à~ƒ±é6v¯n3Í«'¹âİèè¨Æ\rÃZgN«ÄÈ Êr¨ä\rzbea;´òÓêP*\rB‡uÿTP.QŠ87òxB@ú°Cšä•2q_¨\$8’¾¡©¡ğ87ÊˆéF%aH£øI	‰P.o°2§¤øŸ”‚PŠD?è\$”jtˆØ)U.ÙaRêrNmğŞE—*K\rdÄö\$¤˜la¦;¡.¶ô~\nsÆŒù;¦—àÊi#lš5°äşa!™ =·ˆŞóÈHñÈÏØŞÍÑc/„é4Ù/4Câ\\b.éÎÙzOY*@\$€c3Ô¸Rc^xl4duÇõøsLÁ‘j„,ËfÎåRÊn\$æ—ÀÜ¼©®‘fÄ4ÈçäÃŠø 4\$`9ÔÃ2ÁşšÁr||SI a\rèµ§Õ¦g£{*?’_L\0ÒE‚S\nAÌE¸`Ù­Ä2<>GŸñ \$Dä•á&%hpÈLÊ\"a%PæMŸSÄ[WD+<H¾2ÂXËÉ<Ä&Åƒ@LÊû]'Å3BJÿJV?Ç`1‘3ÄgÍ	í2ÏÉŞ-2×&ÂxS\n‰˜¹Ã ¤J•”à'g}ÎŠ Ñ©|oo0àäÁ\rã‡ğÇ×^ËÜ!\"dU2†*nÙiAPŒ`©'™”ÊlÑ˜½šMG’6'\nhµˆ¶Œ\0Q¯\$õA\$ğœ¨P*P_\0D¡0\"ØVˆ¶Ôı(íÔøª•‘Ñ¨	ŒyğáH+ü£G\0óVDm)«'‡\\Sõ2c§*óœôñÎD%mI™Œ5h=&3—%ë[nê©3³æ‹\nĞ›<Hlù©†øş“İP\n\nÈ~b«¶´\\Ü\nË&hÚ1§6gÌ uá¢MÉÙ>éa5H¬M½z©ı%'Ì%k×¸2îZ%ëyÍC“p•AHß¤R+&ˆ•â7€)¤•÷J›Ù}œÄY¨4¸bÑËU²&Y_¬¬VøWrúd§ïI¥óq[4ÛŠŠàS,AÉ0ßˆˆÙùWJD®ºzìQCaÁû6ËCVDwEªö+B\"ÆL2ÈÜ¾â\\´ÑP‹Æı';Wëa×%ş_\nxÎ4Ö™qÚ9/åt*@‚Â@ ¤E¨Ë»ú–£#g—¡í9×-œÑ\nÒà€-#Ö‰Ğä(›GÆQCÔ\"Á<%§MaH»³À0äèÒ®ğ4€cÒ@ƒJimaIœ{Ún6˜&`ï¨<±Ô/P­-\0‚tWÒ€»Dç-ˆ(F+ÔZè%—}„õÂT(Z-| Š´Eç©2Š’[³È®©™%å›«¸Ú«yFË2†-Ä•‰fÔ ¡I}V&à†£œ;\\íªİ0lf Ï¹8‡TZr	õFåâ¶¯2ŞLé%1„ÎŞ†&r%ïFF,ğÍûzfš<mâAµ¼ğ¾,v\ráWÀOÉÍqîo™¡[¡S’ñ^N¼ÕÄ½åŒ£“[{DxÏ\$ed1äªqaêî^\0Ú!~å=•6QÅg#Ä?Ò×ééEêóË¦½!­ÒäÜòöuÄzĞxp­³—ØZŒú3¾«h‚³šÈu“¿ŒZûÛ{–C9­½–ÿ•Û‹Ş9w6;~ÌÆŞìš;Í,m²÷Ã/I¹Œm\nmÑ;øõß.”âœ3ÁH¬ä¼×æ>6„>\rkZÁ¿ó|~¬rU©Œ˜ÕZ³^5uÈ•}_'e^ºMNa´Î«U2ô#cÜ~ğ<{å?ã\nïî|ï£„õÌ¯×_>‡7ñ~KÌúÒ\\ñ¹B¯]²3·ËuPˆ'r¶…d­¼¹CÜi”üƒ°ï)æh¿/²´¿!Dòaæ¾\"Æxü¢„(‡Tú€ÊúÊîÆÃ,(FŞ[Çè:+DÿE²ÿ‹¤Ä^ôN¾¬>X²áÏ11ï<ç,ŒÍ,:FÂ‘HùK€°VIĞ4ò\"îlB„ñîpälr+\0ËĞNBpz‘ƒRüĞ5°TFÄB	êX¿£„c\$'Äj5l6OTù0B#°¦÷fô°õ/\0ó´óâ:Å­Ğ_FDIÈ†ƒL ÈV~Ì¾ìĞBc\$¹Ê€+ëZDgı…ê¤F¿°®Fü™ğpûeMp¾õ¤—°Ò£‘\rñkÌjì‘äğ\\ï§t[°I1gPù\0è[¦ˆÈ`×–ô±I‘Q±PveñHÉbÖÊqMçäÊD­o§Œ›q\r\$3¬uc=Dn\n„-ğ„\n¢ÿñ1ÑvòÇb;B±ğL	ÂaÄ#~E\n\\J~ÀŞ‹m\n–ĞÖLPH\rhæÓ…¥¨ş2ïÎõ‘Ü÷‰X\"qÂZG,!Âæ-à–qÒ™NM4øcä×¥ˆ\r®¸·o£ ğtd2\r€V¥ ÒÈì#ˆ3ÇzŠàÒÇ€/D%¯â›é °\0¨ÀZ<5âò9­j÷ğH\$Lõ!-.øêäòh“(Ú ç4\\¦ìÀ/ïëJ/2A)T´z/\"÷B‡)‹ ~©bS2Œx\n`»eæ6‡n«…2Ûc¾ÀÒ^8„z:)T(ÅŒM‚Z+ãĞVìD.®)!ËzV%÷Îg-Òró«^æKó-â÷FhÄW/rîòñNçRìë¯:fƒdJŒ70ÌêL:kHVÆ‹É\0qú¿0T9®~¶à@³nŞa\"úÅS:³†3ÀæÏP0Ë¤-D\$‹³æ2&G¢º-Àó6J~=¨LÉpÌhëS#‡8?Ævïó~±ààD+L*àîí.iPÚn\0‚(BØlD*E€"; break;
		case "ar": $compressed = "%ÌÂ˜)²Šl*›–ÂÁ°±CÛ(X²…l¡\"qd+aN.6­…d^\"§ŒÅå(<e°£l ›VÊ&,‡l¢S™\nA”Æ#RÆÂêNd”¥|€X\nFC1 Ôl7`ÈjRæ[¬á-…sa_ƒN‘‚±ÌvfÂ~C(BKær”Tò§ˆª©JË4G¯ \"#3øT2ÎŠŒÈT­›rÒ<ØPß£Ø)cS¶ÒIdŞu'c(€ÜoF“±¤Øe3™Nb¦Àêp2NšÓ¡ Ó»:L[yú¶&Ø\\d¤\\õÄZuJĞÍ-tÎ6ÍÈÒâYÌG'•Ë¨kúà(§«4›ŒğkŠï)¼®›\n›»bÄÆ¢îà*Ã[^;Á\0Ê9Cxä”0mhÈ7·MpŞ: øáCƒ„(9ğpÈŸ¯	b¥§L»ş².‰A\nó\$Núlî(êÄ41âŞE\n\nV¤‘bÌŸ”h\\b³>îë.X¨ås¬¯§)Š–isC,‰	VÏ´%2ş±Pl®oá²œ-ÌBÅ2E+qqÉ±„z´EÉ3¹\0Åë*ÎB Ä‚ıÊˆì¡\"–(2dĞ±Ô!±3¡	BÜĞ•I\n±\$¬ƒ¶¼.…t«.¬tÃÀí±óR2ó\0 Œƒkã„¼2×Ãƒœ=Æ1·C›â3×5Œ\$1Bhî4¸­<80¶1J9`@Yƒ@ä2ŒÁèD4ƒ à9‡Ax^;ÜpÃVÕğ|3…ã(ÜÄCœIáx\r°sZøŒĞpÚá\r#xÜã|Ÿ¡‘YlõÒ\n'+ÉXSÖ…JT?t´”Ç£/[OãLuFˆá&Ál—,ùj¤\$úWB¸Â9\rÕú\nŒˆ0”!ª•H¹„ö®H¥ÎB¾&8Ñd eìâ5E´H8\"[ê6Cƒ°Â6£+ú²°TŠ:¬ò*ñ\$¨Â£Qñ©Vƒ(:ZE)+%E{\rKLÁdöÆºoOÊ‹qk:”¹lVĞ³\"6®67Sn‚cÜşÅùJş“\nbˆ™¸,ejBç<y]ÊÔbèTáŠ=\$ËçÎö9MĞk)nlì“>Ëq‹‡mÜ>‘‡n[¢È§TÄu‘Æ×ÒœD½4:_›PèKÁ‡çÔä¹<Ôä’‘ÇÛ|]ë!\\˜±ål~Æl<ó+ÒÃ;õ>¦!I°Üô9t˜hêĞâÔ^ë\\:Vh®PK3A„<°FH sÁ\r`Òà0eÀø›³ãPÇrFµş ä¡™şPğpÃr¾`AÌ°ÔT\0r°cPÌÍhoÁ˜6*óŠZš=e•êŠÀy°_á¸<‚\0ëCª»W¡™«‚\0ØÃ9ñkH:(ªC8aƒğ}œ?ÓâN(`¤Æ'¥/Xê8‰†\róhEi \n†©›µú¢²¾>@V*àÜ‚Öc†a¤2+¨jVºÙ[kuo®Æ¹W<A`¹u®ÕŞ…á@t`+¼éPÀ”'ï´ÁrŞ	)yMã`F‘ñY1)e±˜¦cÊœTª|Ô(päBñ^kA€àVº'ZkVL­¥¸·—â\\İs.‰ºƒ’ì]Ë¶®èe+¸I\r¡ÀÛ†ÕÜ Ü*Ë%œ›×úCZûD(.)ÏvÒ&Ö\"Œ¦%ôæŒ˜ñ.,JRAƒZ®¥S69\0ÄkC‚óÙœ†Í4ìZ^QqÈEøÂ‚V9Å7”X‚ìÙá¥­ÃCî’X¯\"%ò¤DŒĞŒ@GÈøUĞ\0('€¥B—FRbˆëÉ¨…! TsöH  n‘áUH¹ül¡¶7•œ¡øuÚ´W4t7‡zØOŞ[}©¨âeªz†QÈ3GŒTÑT¾ÍÚÌh‰^>qWØnÁf¯%ÎC¹Æa¢7u¸(ı35®Uÿ†R~”è²)… _ê-‚S’ª¢²J‹\\J+¢s%-DƒGM\n+uˆ©G\$˜ö\"a«O0¥?”¦—^Ôâ¨Hà˜\"hMÁÓS0‹>R–ÔâP¡rú\0 ’@ÃÉ§V2Q\r+Uİ?N1»ZáÅ®À\0@hm‘“™XYâú¦gf›˜jG\\ÒU¸¼(ğ¦±sa·	ø#À\\E®Ú3m¦\ní‘¢-H‰#m5WÕ‡`[,6ÃLa¿¶'‘†Y…DM¹G\\Cñ9Ü@\$Kzœª	7ñ}s¬ÅÁ	—Şµj³0T\n!œ†™æ®E÷¿\$šÄ}z”(â¶bRÜÃS.b‘½„ğœ¨P*P›\0D¡0\"çW0®]hIo@(2VÔJ8poË6'ÌÏœH¶(Qä©ÂŠKé”†Å®ì¤œ\"JŞ›\"Äh¼¤”²ÜRê|>Î¥¨å9^^Å°eŒ®ÙÕöù†‰°#pÙ³LW”ë«Ò(FSu¥Iv°vèô;İY±ãê‘¯J)T ^\\I„|Â‡e¼ò‹`6Z5S™¤âÄY]cüP©ŸË÷pDŒ€‚<Ûz¥•üw`î·˜ÊŠ%WÌm_›n„Fdñ>ø³[z„Ã˜“\"ÃHzkĞRyÇ¼Ã)·¬•±ÑÒ&‚`o\\õ°ØµÊ^AC9³¸4!·‚ıõ•Ö„º@€©4)äEâLäÚ†PîÊ1Ã'e­”È„İE˜t×åú‘ÑHû´{¦vuW§™n¢Èëé}h¦[qÔ•ÒÒD£J’)¥Ée3ê@:,ÃYk\\áZ>ŞÓ«aõ3±i5ŞŒ»0èİ!dr@ÄIæc%ª£¥¼NGĞ„¤Õ‚	N&zoµŞ‚àŸNú«\nP „0/¢\r(f ^Ô:+qÃDå¥0&‚\"ïÅÅÆªq-–74#h/\0*6—¢ÄíôM¿3…pŠ!`zıê\0sbi|[¤zõ6ï°(§òóaLÑ€zÉÃâ†ÌŠµjÓMÄ„ë†ŒÌ(ÿ=}ôÉÛ9QñøËÈzÏàıoæú|şärÄïŠLâÜâD¯äı®@ÊÌ²A î ¢\$¼bT(kÌ\rÎTX«Ëâ*ëVÇ-.,(ÁÀã(‰o-2#gø%MÜ,¤îÃDR1F.Ô\"(ş¸%bB&»bXÆ†èÜB\\y.H¡VöíŞc¤ÖIï°xGŞÆ‚dĞJÇ‚,GD÷ÇNv‚4PE@ùDj×BˆĞ'!ïŞ˜ÆDß°Ô°Ab\$y\0h1ÌƒÖe0×mõâ6—â1pşvFGN‰0şó‡ß	˜Ïğl%Æ>Ñ¸F¦*~«¶2\"snÎÇBÄÆjdªxìÀ&D²Åhnøæ2G8?ÌbÜ.bd¬K15c¦7ñ*ê°ØÔ&Šê @‚\r€ÎAÅ\r\0Úí Şk€Ú†\$êÑcÂ÷‘`P\nÂ…•pş×-vj\r ×í¤{Ş–ç!„zQÅ.%B¸gŒÕ­®ÿqÂvÚ}‡w\n±¼ug[*)PŞuîÅñÀaÑån=\r'jİáoqw®±\n’Âª§îØD^1Ì3şşÒ-«Â)FÂ2…¤Õ«¦{ÈùHûÅgÚÕLÉQ:¦ÌÑáq\r…%îÒº‚–Ìâ!Që!{'[\$’dRgâ; *ëB <¤öë­v!PİÃPCİĞ9áfp¢ºZB*rª»¤ĞJ©~Moj˜dÒšı‰ˆe2’ÕÂS*†E­^Ø\rc!«lgñÖ»¦[*†3’±jº¶çWR„íRx/±à*?ğ¢ëÎÀSNúì….˜#Ò êdpd¡m%cë(b]3Ò|Ù¯=3®‚–r4ó<ßRX=gÀW&‘w&Âó63gsV=K.“s97\r˜}Ò8GØm£	Ñè+‰lq…<'H:H3òF%Éi\n3Ñ Âòz²>Ói°Ä\"D‹;óK8“O#³Êzè<CÖG2kxÛ=3†ó³y>¿>ñÛ1=#\r53;3\$ÉÑ¹;‘`—P<óğ=g¶{oÁ;Rk>tB´#Bc·Aóã9sÑ7”5?sµ@ò¼h´#‚Rh‚=²#@\"?EŒíÀÊîRB‹@åd‘F¤/gFTh5Cv£åÜ®i ®îÚîôkH4p§èöBAªP³tfïC £Öğ{<2\"G°Hóu4ÓxS”º)³ä;tÇEÓOLä÷& Ö£áõDRôÿKS91âÆOÂ/D²€PtéOfø/&hS¼zìÀüæâGt?3í\$C×?Í¶Ç-,Æ°Ì2mâÒs°ÿ(jÜÂÈø†sŠªm\"ºwU.ì€1ª/0ø2æVûedO¾&ãË%NÚŒ Øl\0\r4h£E˜kF¸8ˆ¤\rñ°ÈªY@ÌšËì´(>\n ¨ÀZN’Q°>Qæú-ÀG¯ò\"1Xqhjg¤”!Ï¶ØloUÂóc\"	µ„\r5ˆe´Õ‡c6±§\0³1<ow\0@S€T`DÔuö¡©l×AJ‘2ÚÂ@ä,Š_%®XC’äEZ£æ/b(°„ê¸ÍÀMBÜoC¸fí1ZùD¬vâ½PìÓL:cÄcöOS„¥d‚PTñçNE8á¶c€¨„cv5CYFô†\ràà•E\\çdƒ\\öV¯Òœº3ÈdÂBcG	uAfA!¢Gçpp’!‡lF}PÅ-q‡Noû.SnÇ\rÈøÏ´@¬W@ê±–1l2‡@\$gt&T;OúÚ–DÔ6S‚4»şQÍ”R‰ˆ¸öü2#>Üà\rì¼î’kÊºQ‚f@J¢d©¤6&`	\0@š	 t\n`¦"; break;
		case "bg": $compressed = "%ÌÂ˜) h-Z(6Š ¿„´Q\rëA| ‡´P\rÃAtĞX4Pí”‚)	ŒEVŠL¹h.ÅĞdä™u\r4’eÜ/“-è¨šÖO!AH#8´Æ:œÊ¥4©l¾cZˆ§2Í ¤«.Ú(¦Š\n§Y†ØÚ(˜ŠË\$…É\$1`(`1ÆƒQ°Üp9ƒ\$§+Jl–³‹YhmŒrßF® ÊÊÎ@Š®#eº’µÁ—Ôí2;*˜Á“­}BWoXc)Ë†Š9^PSğ›½'iØÅV¸Õ=ràÂuZÍt²7FÂ/®KZö¯[;¤J#<œaoJ¦ãb½%—2KÉÃÔ¶,ÖA°¯%äÑ\r¢\ròØı!±ŒÖ/v=Í¡û¾lqş*o\$üÀÎBNášÁ ¡M\$á Ä¬&œ—H4\$ï±­\0\n£pÖ7\rã¸Ü£ä7I˜ˆ0ƒÄ0c(@2\rã(æE¢:„a!Àæ;Æ\"¼šºK?Ú!(Ão9 \\±éK˜ºL;F³(\rŠ„‰·ê{2Ö6\nĞæ¯,\rŠ`¥nšD”-+\"Ø…3Ëä+Å<: Ä£Ş¤Î¯êF¾È:rï¼Q¡C\$®“h‘³)£[\$1&§ºIÚ\n£p'1ís&µ#o*ÉšûR)ìkhÏµ5‹ŞË‚H¨/şŠÓ&\$hªii±\rDÅ5²Ô0 ŒƒhÒ7E±Ü{È2‹#„Æ1ÇÃ®3Ü1ÜiGĞî4ƒ@Ş:ÈCA\$r\\›*—°Ğ9£0z\r è8aĞ^øh\\0Ú¶¼ZF8^2Á}ñ}C ^+ağÛGV¸Í\r± Ò7Áà^0‡Êõdé#ó4.í*F…†“²FBÅ‹zË¸1> T.frõQcÛWÕâµº[À»êbzè5L*°§(Õ(²B¸Â9\r×:\nŒˆÃ9, NÙ·%í‚M)©ë¤•8ˆí–hoÔØ#H1 ¸)<³K§ÉdşÃ6s»ciRYÿ-§ËJÌÄ\"üæu2Ãu·AWY¥ƒÊB\"âŠ¦í²;çäRä›ÏèƒÇÍ ÅXœ(İ#Pò­ÍjoÙ0ƒ)-óKĞƒ30‘eM‹a|ƒ7.ƒIJznÏPª|¹>¤¨ì!£öIëÆÎ¸îO•ªm~šÆ½º†ì)Š\"b105É;vƒJÿL²I!ßA‡Õ£51xÒ9mèm:³µŠÑÕãT(ï´Î¼öÂ¡Ôë>8Ç|ÿºˆ(ZVLj,şœØ&l™±Ù°@S¸yáq‰6ÇA¢ÆŒbHs[gO\\ì™2Ÿ]ÆtFøÖ!â •ÈÓdií¹È’ •[²ƒ„šA3Öüz	UÂS°ÿ\nk5ï,­‚\0ÚCšB_¬…€@êÚ\n+láÈ0‡–\\Ì	œk`ø!²ÀÌC<o±Ü&à@µÓr2\r!ÍÄuQ‚,\rÒ6G£ù#C(xŒas2ÄŞ©ÏÑn,¸Àè›êxO©ˆª§G0/JòyçI¿Á´OQ#ìñ˜çN—!Ä@¢3Â0tÑ¾;Ç€ò¬™h•\nlÉn¦|Œxú!Ğ´+M´¨s.¢p	jG=ÿC§ÎT%ì¿,óÄLS31ÌB·#“-:ÌÕ•4&Ai©rj,Ò=6\rÔÛ—eFo›xŒwÌŒAå½Î–‚0È‰<dÌ*€Â‰‘û'@‚4.p@µ²ØIP1ÉàÒÊıı€°6\nÁØKa¡İ‡±DÅ“c\0½I0èÊØÈ\"Ôõ•àÏ!\nñ”O†8G¦Ó´ÖIN€î¥Y4	,:B‡i1“âä/ŠòŸ•Ä”•Té¬ÔÓ¡0ÉÜÃ’–¨I„%@¸RªXÀ˜#a)†0æ!HX›bìfLÉ°İ'j!B.„ˆœó!\$1PTsŞzƒvK{í;qR}¨ŸMU(ìÉe9ö‚ì”ã5©Ç¨‡T·^K!Ì1§ËĞw\n(¶ŒQTt¸©û,¼6À@‘ĞpE´h6†VÚC4›£aÌ:®5Êƒ­Æ\r¼3È…Ş¼AñGR2æ‚\0ÆÀ)@n§á„6IòsÁÎ(\$HÇNGš„A±Í¿Ó-`ĞS©.…\0/’f¾‰¥ŞÔÀ@\n\nØ),åbÍÕ0E‰œ}\rË`1ÓúxCz÷A¤;™îr÷HèşE¤\0Ş½n*)¹ÇV·Ë†ı1¢r´(Ñ§–\"GÌÔ;9&fŠ„ZÉQúöi%rHtWx²pp^‹İ%\$Æ;pÃ@ia¢3HqÑÖPa†4\\hQ«ƒMD±4Ö¦yË[÷&#DG*èéHËå¡s÷ µ‹7RéUDG?¥\$Ë1Ë|½R©<›‚:v\nrk³&1©‹™ªŞHŠˆÂ–o4ëw,ÂPÎiMÇ7\"Hì™Y+eyÃ¦&æªzVL¯\$ÙÛƒ`æ}3TÅ‹z?M‘lĞ×%%J”=ÓNùı3Î,‹	c¬©äá:‹ó§4º6ud\"O‘ÁYÒãTÏ ¦ŞX–tÃ‘Ó8\\\\†Ó\$¢2—­õÈ-pbàÄ\0o”4)ªsrä-x©_JwF_ï‘x£ö*©È«’-z0TÁÏƒKíµ£âsAˆ›F~¦8*«Ë‡(ÙĞÄ£ox13ø0‰¥H³XcysI´MF[g×œ­ë¨ˆÊ‹t¿†ôQÛµ‹è³Å…yRÓ\\ÓÁ‘<F]t6Rg†*@ŠÜkáÉºßB'–Y-aMD¿(}•g¾Y×áİV}°÷¬„£´é±®0À+kè0ĞXÛ…÷ı¿ÇŠlY;TÅ¬õ“YMöÏD\$@nú°¡bÅv(nöÿ,°a_€vÅ<Ïó÷fÍ3ÑĞÅÁ`Úøb°´,ğåFTìĞHrVG—m}°C L÷Ö\\¾\$Üî^Ñ—:]1˜¼xd=Ù[ İ\\ñ]tòÜ¥æÎ½“c\r¤¤\n},uBAøQ8JLİ!ı(wït\$=Û·€ ˜Ø†)°:İÛ@æ¼àÊ“…ä†ºï#f‡kX‚Ã\\>\$\nÜmR\"„ªk&ÀgJãÉ²ù¾r& @’\rÌŒÄ`è£\$^\r¨Œ\"§Š@rõˆ\$jÅO“k«cFÂëô ÁLÇ°X€îv{£¤cÊ´N¾àâåÃ²æÀ†ÈÀÆ\rb\nf\0F„tË`Ë	grBÂ˜!EKÈP.„ƒî€ãĞ±Ğ@E¥àÅ Ä(n4k@r÷¬ş-îlªyÍ\npˆ +ï(5È”PÏDŠ/8³ƒĞİ(ÇCdácR ¨\n€‚`\0â°ÈGÅÂ`\\HK¨[àä“dœSÍŒ\"fj­Iè×KTQ\0n`^Jm£ünQTœ‡öñMøÓlüÚÌô8BJ†æ?Í6×+ZãÏ œ1`=å¢á-4Ö#¿Í\"—!aQZìE\"-N±|)â˜ò:ÈL\r!8ïÅÏ1–Á§Ä&fæ‘dN­ÚÖQo‰Ãís¬€}_#Œ|ÏŠòQÅÈRA6'\"vVè?Ç®Õ.ná\"Fí¨%Î(pÅ\0EÚ‘2µRíêƒòs0Ñz\$Ïş	r¬¦,®N(\\p¨4åN¾ÂY#\$æøğgdö†âr4”‰+6È#,·GÓ\r'ü;è<Ú‚ ˜Á'ª\"8î ÁJjizèãLˆ°fı.Üûæ?ã{''Ø„ç€1ÂFæ—¦ÄªœÜëéd(4‚Ê+Ä4‡RÇ,²’LCdÑDÕ-’Äpc|öÏ©¯­CŠvB?p+Ï¼iÏÃcd˜£\rÃ°yñ°åa¡0¯À=ÈTn“[&jçS\r2’á2ïJŠcc36éFp*‡ß…:ÑÍ`„EVrâ`vè€ù˜´Å‚tR@8`ˆEààMÃCEƒ/Ö8GÚz“‚Ç®´BN–=Kp‡h|„j•èpy0O9ĞTİ†ÜñCÀç+%3O0Füİ.«(šWÀ‚\r€ÎFà\rL¯ø\r¯şsìôSªj3”9L4…à¨~ô\nœÏ.0ˆ„Sß‚¼ğqÑô\0È2Ì(´ qèY2Øo0ôS-,îOóGÓú…3şó42ïQ;±q4¨H)óô³Ïî®œ»ESE±¤ƒm½4‚çFt	E”D²ÇCÉÆ')\\)°XHåÍÜàq™3Ü†‚8œ¾C¡#¥ÔcT‘CRv)Ã¤à˜isô¢\$¦?Ò‘Cñ®ƒì°kGóFfCN\"“cÁFÓ1DÔ„–ÎZÖt÷Ns@”T9:ÓJp4¼g„ºQêNçšDLav¶’5«gBôÔVf¾®MvAe/ÆüJ†€¶Cïäª¾\"£:Ç¶è­0os±K¨/Rdã®@£ŒrtÈ4O	ÉOR22=5OájCv¢PĞ~ë°º„îŒ)¦ù&&´ìDëOÔ€—'{U®zÕ³N”^şt³õ¾ã´ı44s.°ı4OÙ<D7\\æşólx|R/14¹NµÉE%1\nÖ‹&sµµ;”‚Áµû^‹;^ÇC4]CÿGUú–Ît„ğvUêr´pó²ubµşàğ=åKÆîtr0'y)E˜šÈÆ}Ô *%kèîö%LlL³+_Óôñôõ–h†¶o`h\r[‹yHoR7V3ô5aÂMGS!bPZ2ud\0uÒ¥jyb“·LHgL„Ë]­½!C^–¨uª™l5+pÛk–‘fÓŒ÷Ââ,E‰Fge§¬R({pÔ1T}I5Ç@¨T´Õ£¢ßEqöB¶ûiu]ÖpVìî7\r9eo”û\\H#`¶‹k™HqpˆxU7wı]ÖÄù—#p¬ápè~‰SÁ]è±¶w\\¥ŒÍUÃPö3iµÙhÖ¢N¦r|0-t¶ÂóÒ¸0`	0¦\rjVGÀcw7‹•w‘	w–Gë‘yËØºLgxğ•yJ-zĞEr!Bg<ë¤¼×»\n®\níg\\œ“g‚‘0­vWo_6†Áµ»}C+~Ö•WsC·÷w–³Õ1}kmmSQ~°ÂXÔ^xÈ…a%%n±ùíGóo÷å-pÒhjİ˜3}Ø7s6ˆ–?‚øDJX5CwwaK)'Öş6göÜ<ÑÉ|h®AòF)1q¯j›sIïOhIÈxbq1YIÏUs³/–·‰\"Ô!Ó+Æğèä×71R­SY+â,ì¸”!Î…è|‚ç{\$˜IMt±‰˜Í.øÓE“µƒßM”b À†”àØbÖt>ŠµFöS¥q#`ØU85”ÿH.NÃ¦ƒSURã±¤\0ª\n€Œ pÎIhøkGqwØ[BäR´–›M³uVä'’Ù”Şï	Ø˜‹èœçúŒR…x†™X§âß•—±†rdä†ÙQj¶Ï&'ú'¹nn	¨ù‹lÄë+H:„ô1ğ\$)ÈS†wg<­mPğÍÖg±c›mÕchÀ:‰ÎÂzÇz€¬ôw´©Œçnpï2STğ­)ŠQëS*È“92v¬Ÿ²öyõF„øÚOŸwŸZ/£Ÿ8g¡yt‹:•Vu~8ï•ú¢Õ¡ãÀ™\ri \$7¢z9¢³Ï°'Äg§tUöO8™­DLƒ3S¡£TãêU(¾ün¦›¶´ô/)z|üº€Õ[<¨Tå*6Y6œğxöVßrCnõ¨'°Æú&B®ÚÎ¤’Ù‡ÆÍ÷e'5\n¬8¸ÏŒû“ìyÙegIPNÍ*²·TkL.4ŒnˆSœH[HxĞìïêû:%¬@\ràìE ï@Êk¥LR*û\$•×`Ø½~\$8@"; break;
		case "bn": $compressed = "%ÌÂ˜)À¦UÁ×Ğt<d ƒ¡ ê¨sN‹ƒ¨b\nd¬a\n® êè²6­ƒ«#k˜:jKMÅñµD)À¥RA”Ò%4}O&S+&Êe<JÆĞ°yª#‹FÊj4I„©¡jhjšVë©Á\0”æB›Î`õ›ULŸªÏcqØ½2•`—©”—ÜşS4™C- ¡dOTSÑTôÕLZ(§„©èJyBH§WÎ²t|¦,­G©8úšrƒÑg°uê\$¦Š)¦ºk¦ƒ­¯2íÅè:ÇĞ4·DZut©*#w=v…½¯ì¨pÙÄêy— lkuN•k­AAó·U2r™Ç¨İ¯^Ò™ÓÁÁÑğÎ^ƒqèëö*²jö«e‚6ó:KñLW£oÓŞö@MÈå ê\\\n§”É\"ôÛ=îkê½oÚº(»Xÿ§Ğ¡Pï”Ğó†¼ÄE1G\"Ñ26ù¾ñJB¨@ÎÒî6eò6Ş+e’âÎ”ÅâdÈŠÜO´HäXõÄš6Ø´®z| /¤o¼OKË(#­ZœóÉüŸF\nÒV–¯)‹š2ğ¤Ü™­o´…1¶IÒPöE¥ó4¼È{A\0§P”	%\$\n²ó ëƒqÏãÙG+lšº\\JjxIË²+H¼£O\\-+ å,ÀÑ9­ºH9„i0Ò‘œ 'bºÙ·M’Ê9£lİ;A4‘„ğšÒc¯#m,‰#CE4æø§oKPRt½Á‹‰-YF¤·Ynüæ8K‰?½•½>Ó'Jj»GS:#[01*<Ğ4’¨7¶Á4éÆûÑD¼Ït%D ô=P®Á®ê·‚¢tÒNô¥P )Õ\$­ãO½šN'RLKØò]£TÍ2‹KKvP®<âÈ6#pÊ9S/e7NŞ˜<\rPÙÊ% £xı¡ÒËï}(qñfÓ7RÔóé‰\0x0„@ä2ŒÁèD4ƒ à9‡Ax^;îpÃ›ç9Ø\\7C8^2Áxà0c˜ï¼xD³ÈŒ›)QE5M}xÃÄÒÇÎ6í=I«mä!'LDZu™”ƒ®ÚfU[3Î†zÒ´ò²ólsó\r<¤ë‰×®=”\rÚXQ5ÛEXuêãeñ®,F1E±ÍÌ6ÄüŒ5ÓF>§¬¶­ú±O/B¼¡âŠ\$šÖßŠo™‘3—€çÙv”vŒS¸ªšòÕ_èÊâVS¹@?Ëñ%<3zæÎ{L„ ¡¡årçÎ¹|¡<ˆQ‰ÒÔ<ˆQ’%ÕRƒJ7e…\rw0f	\n‰è~‹ğ–B¶|¸„'N±ù«EFÌ@ˆjâ˜L(T¹Mëñ;ÏxìÁ(v‹ÚZÍ9æœè¼µf§`(S\n!0š4+\nKÌ™?&TV‘kèR%\r´ÓÊï\rë¾}nÕT<&¦P	§BÈùŠ×cŞV'ÎŠ7Åhä¢P¸§‡I‰˜ºöÇ£#L>Å’>ºÿÍ‚‹.)î&H³ì.	Ó·QÆœÙÁ¾gÔ*BHö¾RºeWSZ1^OŠgÂ±Ğ±*NlO“¥^^Iä²‡rÖ\$œãğFËìƒ'ÒÛ#¤£ºì‘±Æ ·4^`JlO%˜»£StÔ\nã^. ùEi6ÓÌâŸƒñÙ¥¯Ri}kfK9&`ÚüÜtÌ¬švf€^	LÀù]£5v`æ¤Î ğZ'ÎEä‘gÊºB-aÎO×Z¨¦–èZŸep”	ä¤~´^P•ˆZ¹ìdÆ0§àØ‘®¦Ì_ÍX\0|+[5ë<é)LÌÍ{-ò†˜ÅfP)÷œ)ˆ \nR7MÙJ™…Ä¹fĞGºVšëÚ_’p¸À9\"ÖM#ÈüûTåc¦55¤ò—Šfg§HÔæ™ò-\ryÕfÌá3ÊÑPÖM3â W0jPÍx(b™®µöÂØÛ+gm-­¶¶öâÜë£vo\ré¾ğÈÃpa¦Ì8gşU{#Óìÿ²ØècºÍsÒb¬5 ÀŠì>ÌDË•Ø„vÈÜ×+¢İ5ÑÃìœÚëŠs•m™TšÁk”„s‘¬…ˆ£©V¼m¼;?‹6Úk¢TíÍ]·¯Åf×¯7j}\$Hò6Ó4`šgTÚ°í‘³6†ÔÛspíÉºWVîŞ[Û}¡à:7Àçgë‡v|®ËóHÑÄ©€V’ˆÛZ…°74a~9¶[(-Yuî¬Íeª“”„·›8dû]5Ô)•É§ºì™ªÚT¼ï«¬µ‘5ºÔ­í¨ªäù­£F·kJ›ñ:¶²im<ì0*±/9ú'\rêÍ¢ö…–(UB€H\n~²ÓOwè•¢¹K	« PYK=+lb¯ĞrÆUR¤&šy(EY©RÌ¼«d¶‡Rør…¡4pTæ_6ïÅHT(tns?y-	-NcĞ¥VÒ,^óNgı8ñCeqª,›ÍwqŠI[ŒF’¾{{zr+ZHÉÈ1NS\nAúBèº‰ÁX‡y	Vºµ®s¥uZÎQhtv_6ĞT­-À‚†ÿ\nFZx~Ó¡%ı‰ªÂktü®İéªSP¥?ˆ€Ç¢©¡¶h‰“&  ?Ê<´Qİ¥ªwD‚\næİk³>Úın5´%ºARÖùWq»ÊüñÃRÜ¥?š²™Å9ï¨Ôïu!¡*u­\0Â£I‘&‡`¿å' 	â”ˆ´ÓçBô°„\\Õe°&‡O4êog¾²Å	B–C·Nn_¾ó{Ö‘…!¾i` ÁS-Şª{UC¶«qXq®]GbLÚ/püÇTîTš\$Å-nçcÅ\\ëVñëÒæ½5…›Á/¢À¥æ]TJÛ!'lœ[İBŸ˜€‚”>Á\nç÷Î&Q´ñÏÌ‚Üiåã ‹˜&â1\"Fp6âMbuWÁùÔ{çö|‚‡põ}.‹ÄøÑËŞ‚qÕ*Ç‹Î™t\r}İ•S¤©ŒbwÙ{-ß‘ç†)áˆ¦©oàğÿO_œh°N…9ì%šãp¦BZ·¿PwmÊ¹yìŒÇ™H4ª¥d´«2ï€§aŒL‰]‹—oj„5ùy_èdnfÍ”ÈêÂeOÌŒ©˜,˜Onğ†ô\\ÂBw\0ÊD.*J'CxdÄÂ“ÏfûGZù¥¬îæ•c”,ÀtWj¢WŒ²ê¬Â†£Ö†Œ¦]Ï:BÎ²<Hp*¦^Mê\"4‘JÒ æfc¬êN¨VY¡l|NÎAËbhh‰bİ	@¸O¸úH¬;ê4êtó.Šû¯ü7Œ¾údğú°€şHRÏĞĞ‰\"@Ï6dæSŠÂ¤gÜÜ\n¨èjvĞ­jã©–.+”¹#ú¶d†Æ\"zä¾R\"6ÎáL\$ôwHf>Ğ”+Âtqâºïx‡ÖÉ\0007°jd</¥ÊœnmPÊKÄCÊ˜ù0˜•Ñ>MöC>	’shóO²aNÂÀdª\n©Ã2ö‡zöÇp†´TïÛEä<„÷pqM°õHì£Ñ…Éì4‘ˆ¢î©VĞ½qœ	 Ü\rv\r+úz Ä0ÚøB¶»‰\nÁ¸#ŠUêÓ&uª¨›¶“\\ã) WÊ¯&túßi~¸ç„ ¨\n€‚`6£È»† Ø¨\"û¬¼*ÍÆ àêÂ'8|Ïˆkm!Ì:N`{@^Fz®äÎ§³%	Wì¸•©^~b1ª†hI\n“ÈŠ=„xMpjÜ¢dª2X,,ê©H€Æ‘ÌZ®–€„\nŞô)	%òrÈÏ)+'âË(%× 7Ñå\"Šİ'¯ŞşêÆG¦ÙïíJøŠîo)Ï\nç6èìP0š:‚rì(«M\r–ÊŒd-ÒŒøÌ¥bòsò¬şÒí%`A/#+eıHŒ•Ä¶Æptù“ªò70ÒŸ1_3+'k’[(f¦ù\$,ÑReŒf…¸Cc¥\"Q¸fÆp\0ÊW`\\'SZşL;6\$¼h®©Ê5j¬Ô¸K¼„ÏºÆ†#Œ'LÙS9¥‚çîÈWsx¦¢HÜÍe®’DğÔC	Ç:	Xke÷i®BƒB‹”#…q2Ó\"â§í*0fY§R€¥Ûé\\SS˜npEŸ?Å*Mb´{Ò¾ÇQÃø\"ú/ÚúàNÉ0ò},\\ñ‡“BgfF+zH,«\rRu”9,ríCô!)ç•Ddñar¢.bƒÂ¥SÉ3;C´Z—´:/Üh©Æş3¿'’•CÔ€µAÓQ‰94,T‰Gì¢—Ç\\x’˜EI¯IT¯H+fÎ\$*'L¯©8‘z¥åÇBçU\$exÓè€DÒŒÁP7ô–‚âä‘:òØ+pb ëjô\r<¼,ÊeNÚñ£z¶K©L‡Ë>):G2`Q@fQ2Œˆªò©A´wKÓ<Â3'2ò5CJŒB—‹Š Ã¸|¤ÃçÊ‡/V‡ÔOL †³\0ÉMQğÿBÇBğ»C/¯Ct{E…¡\0s.„õAt*è‡É9ğ¥Et«X¯ò­{KEQK„SÔ}ZÃW†G[Z5‡Zu@^Ğì‡ÈX5Ì·Õ?,µÔ7¨çp=Õ¡G•å[µÒ×JRqAdxµ”º­ÕûXŒ™HÚœ©8?ã£-U¹E’€>µõ(Hì.,Òb¨]0%ûbuÑ)–PÒÓIµ÷dK+6- 0v52Rac±:I¶A5T§I4¬ğÊ-!‰]µÍJ“–çï’Çqrû±[bRÃgE¡gŒ¥gÕñ[4U\\öŠelø¢…¸9îâüèvÜÿUµšÔ¬kuJFB+´è¡‚¶z,bÉCš¸6Àû¶Ä-ö!Y¶d|bÔ2!T0F–¼ÔÅ›5¶—ôÓåßOÏ|¼‚øØ®¤¬:9é®¨b:X®…iµõnê­	#ñPŠ6GeVÈ=]sñ‰né\n•ÄFµÉdõ·iô¿JÑwdpNVƒH÷m^q\n7·u 6­S·_ÊAw6«*3WiN¢ÌûW×yH´5hv RÌ”ÛS3Bá—g7nÒÇs{Hyi‡jö‰)tÍ|tÏo¸°w½SI{7ÚªÉƒx·ä'SÚ¯=l_Ğˆ0ƒÑ¢·ëzºù-d©¾D0uÄÅ>Ãzsöz•áG—ÓL	4.'>÷ôŸi•ËƒW®¤;‚·Í6|;åO”tGvx|P>H’ºEÂ†Né„dø¸i¸]xax—™È©±‡!G‡p~øµ¯²£k™0¶,{TòŠÃ8­ÃwtXúÖ…_’aJA#ñ‹—S[›{ãAŒvG‹XÎ’X»fRÏA–\rv´a8ß1¸â…ØÓ–	~.›	GXÿŠa@±'T·¥‹ğ¿wØóÖ³T„GYOyu’„Ñ†5Ç†wZû99Yù…VJeO–Û4äI¶Ûe6’WÕ9UiXCvt£ŒOë“Yd#˜S_XW¹sŒ‘Œî÷ctŠC”0‘Q«-x.ktŒ|w­|% \\\r­‡Ù?ˆoeYbÊ1©E×”¶“—ö±›¹¨ Î‚Ù«˜Ö›”ñ§š¹Òb9Å[Xj{Ï3~“'ØWö±+_Y›Œ!ZV³EŸ¤›Ÿö]4àbWÑ„¤ş›ù¡2·…9Ç`øY—T§&¬ËØ'aÈŒÓàq§ûf©Ó*øÊ¤¼2ˆI°cF–i#f«ÚšR™¥sÉZ_¦5\$3úgƒÔA|¹1ƒt¬”“deBxÚÉX*EvYaÔ]¦·£4rOe§¬4ô#teBÖ=(©d7˜KÀëº\0„™‹JĞHà†¥\0ØjB“yª?;püdÉ¾\n ¨ÀZ¸6eZŒc{<œc@Öòi£«§Vş[#M§ÉX|hïpËkz‰•Ú3Œ“aÄ·û ız€#{(ï©i¦ø[L4™5íôÿ¢†sÚÖœo¶LçË›e””^Ïö2tÊ©l>ˆAzv ÙØC& @yòAß·ºòâ\"ó®y÷zÇX¤=îqnTY¬Û6NÓĞÅq8ò©‚\$V<âÂòãQ©‹t {vÔÜ@Õ¬¢¶€ŸK˜#bb=˜(,[M£WAK-GmÕg#gŸjøõk<’°Ğ¨ôŠÃc ÉÁ9Í:¥oqS‹Ô« Y¡„šq¾ôÅÁ³ó_D\$æÉ7¸3\\‘›1˜À-¿+Ápw^ ÷‡FœAµ\$îkg,P6äƒ˜…5Á</\$	M1îœ²×Vºõ‡Û\r(ÆîépÚS BÉƒÅ<._YBõ9Š7Æ×Ç£‡æB‹®|¼K¤şXè;·/’æp;µ7*Ïv5¹!÷P8Ïß¿œ!˜à¯ûWu­Y0„o†Q€Õ›ÁÀqÍÀ¸gÑ?dÃÂ3¥+ÃÛ…ß¨…R‰¥¤¸r;˜-³%_¨À"; break;
		case "bs": $compressed = "%ÌÂ˜(¦l0›FQÂt7¦¸a¸ÓNg)°Ş.Œ&£±•ˆ‡0ÃMç£±¼Ù7Jd¦ÃKi˜Ãañœ20%9¤IÜH×)7Cóœ@ÔiCˆÈf4†ãÈ(–o9Nqi±¬Ò :igcH*ˆ šA\"PCIœêr‹ÁV¬àÂlŒ§«A„Å0È	'£l\\ËM¦S¦C„9L†ó¶\$Y7Dƒ”@n7ˆa°Êg2œí“©Âs:,XSº@S0Í¹ÓT‚áÈÄy7Kg»É’8ø_…ÄåÆq°¼­œç4…™\$Ès/Øn3‚±f+Cm%`Í&ºõò›m*›zƒ¹¸@2C’À¡¡ì0Â9¡ŒÛbÓ¢(#j¥C£UcºÀ2\$j\\4¡\0Öû-+›Â„„xÈÓÀã£J0¨á\"\n2dñµJbœ¨00Š¢ƒ¬:³Ë\nÉB¢&¦°+òğ7Bk2b—Ã#Œ£{&:HR¦±\"Cj\r\0\$£“ê°¬i©¹r ˜•§\n;0IJ–ÛÅ’¡,³²(ä‘§-Z/BÈÆ©#’Uµç¬Â1ŒmˆæœáS:P:;-ËCGBcœ+…\0x”ÈÌ„C@è:˜t…ã½l4q\0Ë\0Î±áxá\nBÃÈ„J\0|6¬bp3,j4ãpxŒ!ó8°ëjÛ¢€TîùŒ2ƒ½,£\\z9´ »3ØÔŞ#·hƒw¬7”j3µÃ\"BÎ%.pí7\nã\nñJ ¡,OLC …dU‡ái!<Ããd|˜È«SêÉÑTÄ ¨€[?OotUŒ£0Â:“;<¬[\r\0-¢0êılsŒ5¶©zêÎì¤ö3ÊCÒ8É¢Y¦!\"‘¯v5©;Ê#Ïh°Ç)ƒ­Ìœ¨Îu5ç£T´5³(¶ºŒCãhà×2¨dTÃµÈ0¢&CÒ²‡/c¢Z°HÜ¶Şåõá}S#ÓE9À³wÅ¹OpÊ6İ¢5£xò¥/v˜¥.”ñªTMÈì	Z[¼ŠY-v#Ó8¶ˆƒ~‘©\$oÂZ==IbVŒ-[ŸzcKp„t=Øæü\"€s\nmL0ÙLÍÖÿD˜4ö<ÚöÊASÙBª3.®ºEÍ’qô¨k×}1-Çıèg°~#(ğ‰\rÔªÉ\0LK‡•˜¦#@h˜1\rá˜3B’H{OPP7š•¤ƒÉ¡ÕH) ÌÌƒ¶'ÍR¥ˆ2ZCë}lAB2PÊ\n˜)\$T†SÜNQ3j3¤€*Côl–‚†#JP(%€(cá¤ñ(eNhÕR¬UÊÁY+ElÕÂºPªô9+õ‚fÉ‰iZ« F¦z9 \nË”P°bŸÁ€a¬„*Tı”éAÔÔÔ2ŠP¡Tkÿ‡€à¼LĞ.zqA–Å%^¬UšµVêæ#‡(¹ƒrÀf=ÿI•’ÁğInF¹GÎüR¸hDÆÍè\"Åœ„ˆàr‚æ<:!’ÀCàRÌ.ÄN–tæs@	Ä‚FòAQñˆÿ)ÀØ‰J@É¢pÂˆ’†QpuQAù Gƒ;ëS†ä´L’L˜ fdñ2Ò_à0d©:&àœcˆqş•rı(Ò\0P	Bz:€@\n\n\0)4æ8•ÓjBIâ\rÅ\$1–“Ñ+ñ­5æi¡Ôl”J–™á¼;È’BLêP<h%ÕàË2Î6La©–ÊÎ\rÁÁ’È%Š‰Ã¹ºt\0Æ†u]4g)käj—ÒzR/gaL)fú†(\n;óâ<ÇÃ8jf u\$\ri9cüFkRkH6f\"‰S¾%æ>£V…\"Ñ4C§ñ±gí<BI&„†ÄÄ¢Œz'7&ìÌ‡êlPf@Hv#+µ\rNOğc#ÑîÅ›%†l+™&gÌ³…\0Â¢ßr5â[—2A ¹O.nA³–\\K]}a¤1 ÏƒPôøn|…Ù=³Õª‚dBê\r&™™û×ÏóA\rêåK1ê›{‘øÂR‚¥oé¥!%;vìœÅI„ß¥‰ü‡‰{Y´ ¶…4öˆUËhg”'„à@B€D!P\"ĞtüMŠ%d–~™ÒAH\n¿ €\"P˜p&,8!+V÷İƒğ‰\"W-¾± ÚR^#ÈM=¥tö[›¾/ØH86“ÊíZ¹<j¨®\$¬c–ñ9ë7¶pŠ	Sy\n±Ñj–ĞœKÂ¿‘8''OmLğBNšz°DìOf©¬ÙnÕ×æ\\ÛŒN?+§R\r!Ãš,5H	HçÅdÌpn%÷,ò…4TXI²L8µ§âRÖa'4T\n‚µÀJIù\\qâb¡àÂô1@ÂX.c\"\r}ïÎ:¡Q›·”¶+ânP¹Ş˜fº“Yí=à)5«š8ÜÃ¬á®u†Y9*ƒ£ÈtKJ…Ç\"7¨ğM—„¿»8[(wÇËğÍ\$]J”‚Hn™%„:D&zƒqâ­N!|9ÅæN7w®6–q\\šùj˜àåÖºYã£X&Û¶d†:Õ»LÌ¸[ôúòÌC‰³´tëÌ7ğs¸6Üyaaå='ÄfœOQ,@)ÍK\"ˆs=_å±¾¦B,}0T!\$Î\\	°è88^ZL×!°¡E¦ˆÚ©ÕÚÄx LBv1@A;FŒ\0ÈÈt\$FÔ‡!pÜÔ»ƒY•/D£„ar¸­äp	\n½:8Î¢cº¡Ë%“Ïî²‰úBRÛ•®˜ÅÙ:‡êb„Ôv®¯Û{G3L²÷>¼ç\rA 2íö†BÏ1:·lEd*¦±{Óû7zç=÷ÈÖnÃåºv^#>k´ùŞÛİ½Òg©y¾«Úë1İ}°¶À#„w ¤ı“¤bDöÀn×ªiöa\"“.šÉäï¤`ïûÓnO\n9¿×­\0006‹ğq”1^¤Â¸km,ÿ<£.Ğ´ËØ¾ÃgÏ†tŸÎ*ã(î9yç˜Ózá		p¾6­‚	î>çzÈÊÜÓ‚EFõnÔÌ,â&+Ú4¤ZCÏ\"`3ÌıRyï˜XjÌ3ÍHoÌÈ!0<Úï\nv0	¨yĞ6‡è\$DÄ†î#£ÊŞÀŞ8  DÄöqÌŒÁËxHC4·âÒ-ÄÒ/PrñÂ·™	#o)DË< ­\0ÉBÚÛ-Ò;Ì¿b`&p\n‚Ô¦íÒJ@‚\rŒ†Û€ĞKÇÄÄÍvŒbÆp¢İ¥ªñÉ˜Méˆ¶„ëàõHñLªµL°ğ£VÊ@`¬Ë¯\npĞ;òÍ°\"YĞ¼:^ØGGı'’Ø[ñ1Ñ)1/'d-Œ|%Hğ¥Ø¢ÀÂğ)Øğ®ºrÀ1LÁĞ¢ı4ôQfëâ¡ÇUb1Bcƒ63±dî‚öLüŞëàßAPFì\rò¾Pù‘­ëß\"m°8í¥¶pb’;&z%ñÎc&6!…˜^CDiBÒ9bšvÂĞ-Q^MŞ'1ØÄâSçH—°ÈHï%\"ÎêÂÀlM 	Î‰€J1æ¶‚(íQõJ›Êİİ±ö%0f!—£ Ş…ç Ü]°rÚ„OQ¸¬gl_±¨Ãò]%QÅÑ¬\$L¤—Ò^Ú§jvæ¦^p%b†vÃƒ'ñ·ƒ(r|9Q?…Üğåô3r–8²p¾ïÇ(‡q\0Ş&Ã(E‚¼^B3¢ÌOÏ!ÅÌF©†4®Ø2†€G[Òc£=-âı(ğ¿òè'2›íâÜË¶gfĞ\"åí…æ5`ŞR0à]8Í#”ƒæy0S–Rı0Ó.òP3„ö;±î`0’ƒ°`v/\nš43=r‘Òú_B,w’ªxsZc°3òdBÓ6hõr“)ç(^sn-ÆZ'\0Ò=ÂÏ7à†àƒF@é¢1â¢8C\rø­ı9#d0ó˜/é²¤Ó:Kl4“ª×Ë2à\"%:Î›.;Œ\$áÑÃ6‚ÕrY53Ü‰ƒ&¯=7äá“ß2#_N>÷\n£H’{(¦¨+îL>râ¢Æ,NO.Ñ-Ä?A+m/q¬	rñ™/'R®BÚ	â—âÚb(An ,ÒN–®D¯´Qb3EJõOE]\"pd¯dl&æÜÀ]#jï¦2&”8¦ `Q&ğÑiFBåô˜îHÂÎë”ö@†K\0ØhéABr·£ÃRÒíP¬N8iqÜ#D\$0ên¿à¨ÀZşøDLR‚@ëRVìÌªkNÏD¯ŠUÎ”ğq”êò1ïdÉç vÃDµç˜[§.x…Ú1`Ú&ù\nâ˜-°PÏ\"ÛA¸H4O!\$CD3~·ÄlG\0ªá0â\rãİLİU\"oUd½#¤)j·KæÔİ¤ªğGf.?ğhîL¢e!|òˆÚÆñI¬ærîökU“XGáEÆ7UÔô©µ¥YDÌPWYnä\ràà-#â[\rJYÅö_¢Úh«İ,ò\$ìÇˆ´KnÆÇgQ^Ìd'-ĞHä´#ÀÄDÎûDÜ\nUJHÖ`êGÌi\\Gb°p@@ì!g\"b&ŒG,s'.2x@ô2\nÈ1Ãî#3š×1âÍu`MÖB!p2CP\\ÂöL îÛƒÊ\nDB\rª\n²Òùï·ˆ) "; break;
		case "ca": $compressed = "%ÌÂ˜(’m8Îg3IˆØeL†£©¸èa9¦Á˜Òt<NBàQ0Â 6šL’sk\r@x4›dç	´Ês“™#qØü†2ÃTœÄ¡\0”æB’c‘éˆ@n7Æ¦3¡”Òx’CˆÈf4†ãÈ(¨i8hTC`ÔuŒADZ¤º„s2™Î§!ø(Şr4™Í&ã	°N¨š\r\"DœÆa8\"çSa†’d˜`ÆëÁÊ¬xÃâqxÑ?#ÁU3ÒBÉ¼ëŒ0¢Ã\0v4ÃÌó|•Dêp•ÕrXª^e’&ù®TàA‹¼^³ñ¬Ä^,\næÉñx<ïNwÑa¯½rÇg÷ø	µ^\r˜7ÌES¦æ>zÍMÆºÜÜC’şäŒ.0Â¼(c{x¨ˆ#~„Phácºş2\$‚›µ6¬¨ê«ê6>é:*œ¢z„2\n«84ìâŠ9©*Zz§\rI<X4ªŒúHÄ\r£<‚ˆ+´Æ/ìĞ†‰<i¸!0kˆ,#Ã4#Œ¯ˆÊ:0Ô5¾BšDÜ‹ûB6¨kpæ¸0\0P‡Ë;Æ<³Bä¡¢	Zt‚‰#pÒ1);*‚&èa†Y½4(ÓC¶©¨Â7<c  Œ‰M ŒÌ°XßÍc„!Œ#ÇE\rÃ:\"¡ÈÃî;£ãC]P6°¤,9‘\0x“ğÌ„C@è:˜t…ã½Œ\"T²D/ã8^ñ…ğšYŒxD£Ãjşˆ0c2ş™>±ˆxŒ!ô2Œµ`ÂUØ&¡Sˆ@¶¦òàê1‹Û5x3óy¤ì›+w÷ìÿA\$íÂ¨Í1\r}Ğ›:âº1?T¨(J2òª8¾3ÉÓxØ:¬\"Ì´-St´‹JSèÆÏbDø¥Ï¨Æì£0ÂÊA£³\n:Œ´JuF,ĞŒŠĞŠ\n ŒíECEÑDÇI8â¸\r‹Àì7£ƒ`Ø7æâ}hñ³SİF7'N¸˜a•©M\$&F,óŒ'Hâ«ÒwUhúó\$0¸è#7[ÈÏ˜¢&/Òƒ=ßx(ÓaÌî¢ORuùÉà÷˜N›êã+ä!³Ñ3ÿĞh’éĞ¦SÆËAÄ˜‚Š\r»r¼Ç€P¥0rtÄ8¼&P7PpŠÙ\"Óâ¿¢ë˜ñOÉ],Cv`N`„¹}c4ÔG’äœ£%T[Ûõò9?ôz#\0Œ#ÍÇr¤Ÿ æMãr<½3ßx}¹ïúŒrQã€!ïğ¿‘£à_|±Æ”Ib\$G¤6%ÀkMy\"¼3dH¤I7hÅH/ƒ4yQ&A¸<½4Ö¨”(f2‹Ì7˜#8ˆä-!œ0˜7úQXÂ–DA”0SCœ#\rÊ@˜(ÈF€WI\$PÆŸ²„·ˆÉj<àJ, äˆ\"Q'De[˜Åt¯òÀXKcu¥]é#Y«<7ôÊau@ú; SÎş '/-¨¤Hr@°à¿®Ã´Ÿ”ªAé™eŞÊ©ZHUÈyPÀ ŒªåœÆ…~°VÅXë&8¬Àä³–„<p:=-‚{1Oğ›E\\Æ¤*!­n!%¤±\$IdqĞ‘¢¨`C©‹&È–Š‚„[PáDrÑ`ĞDy\n±¿\"!4âÁ6c„3I”\\2k°Ö*É|pÈ8&Æ”Ï6“êafêK22É·³c\r2¹(ºÊP	A=öAF%\r”üqæT\$Š1n`›Wln¥µy…	õ6DZğoò‚eOÓÇ\$ZËıÄ¹'¸§7ÜE-HMQÃù|·qiBJÊN‡sÃA(0*ùŒ‘\niYÙxŠa¾bğ†ÂF§Tğ•àA\nA'GA¸Ü‚4RÖù”.(dšD(×ıo¥ÉÄÒ^L]q!Ğ2æ`¤I;ÿ Ä<šê8Æb„m–™çBUêMv8ÏƒşÚú—Ôµ	›¸ oÍ	áL*EÉ‘\$í5GØ@¥(W^v¡Ù‚¢`Ù{¢±¼ÌåğYõF/İ}(b ÅX?æı¯‘%NŒ‰qdòÖĞ@‚¥Qì`˜©óƒC5šPÈÙ4Ü‡¢ºIRˆv”nrˆ	á8P T®ş@Š.Lô0Ç5ÆHÉ’x#ˆL9ézg‰)••äHÍğàÒLâ“ÅäïÃÀxºğƒ*¢\n°LVªqê6ÄÄÏ¤÷.méƒ§b‚É`§]_R=•æ†ª©ë­Jçhx€“ädós¤®›&ãuÚ“ ‹İE™°(R‚±q€O…© ¬H”0³F`éş‚ç¨&iuÔJŠfUâŠ4§ÄˆæÌímïL\"IGÆÒß† Y™Ú*=!¤=4ŞB\"BŠ2€ô¼h{›‚Lcà:ÃbLô³UÊIÕº™éé\$	¨‘(I£XÁ¸¡ß0e­\\Œİ@#ñ^Í\0¡†#[B, ®mÊVò„Û6	 ÉÁœQZÁ3T8ŒİÛ¤NiPñ¾I*o†0ÖAr–¬4»t5·“êÏ“(ri{Pé‘R#q÷BfOºèª±†4\\Ãs^#S¨Ù¨£Ô‰éy„©£-ô\nvšnz[¸·¥,C	\0Ğ˜y©rœAï2š4O¯Œ,ğÍ1à^\0S{†¨2±Ö1ÊŞöài\\©.”E‡3ÜP„ÌÅr§qË	C’rĞ\0—êšàª:\$!›’¾sqˆ¿<ˆ\0ƒ˜\$>ƒ´P-¡wÖñ“2œ‹9±½Ì{‘ôkÓ¿N‰ıC7)‹Ù9œ7ƒ´[Ş×Y‰Ié|Ü’“ò€ƒ»K\"dT‹½2xSC‘›¸)ŞÅcjQÏN(…0Ÿ\"²ê(Á8Şp¤º|L˜ÉRfÈÜŒ¾ëzÓ\$¦a‰çvt¼B“|õ¬É %U]?ñ+ÀÕr KJÆ@u\0 ÷F²KºWÓ@N¨aª¸Ş©,~i2~A«Ò\\öãÓ7zù0¨—í¹ÿ»2~ù¤;„ˆ‹şV¤lW×ZY·:÷«]\r\"Úëm€èœ|üÿ†ş®D~Ï‚Øÿ­p[I‚ñ,ÂkíÔßÄğÄeğh ˆ@C\"(ÂúÃxÂ†l¢æ”@ #;,#\0åbB\$şĞğ/â\nşK`èFA¢6ØáZÙ(¦eÖí'C@ Ù\0—ÀÚeFFd¨(n\"> ÈLìî:¥Öı/æù¬ˆÊ§bÊnÿ\n­…‚8÷ìvÊéºşIøÊpÉÌvp´êç81ğÒÊÌ“\nJ*ÈoÜ{-M\r°ÎğtOşÿ0eø{Jjàèeî	\0@äwƒç®^çç½\rÎ†è°Í‚uñ>±ênª7õ\rî³\r¯²ş¥´vÛI0Ûî†äM²‹ãt°Ã_T\$£x„p¾dÒ/ãä#sêĞÅŠ§\\3¬\$%\rX·Cê- æDJÁÆJËd÷FŸârsæ##Îp1jµ.¨g\"D¦å¢ñ‡>*cê½À‡í¶Öå‰0‹òMÅ7DÄ¬]‘xÁä¼üYg^aH¥‘G\n A!eìôPr¦¬¦’²ÖĞÍ!oÜy‰’Eé#õŒá\$M¡Jà-ÂğÀË#†Tb\rø3@‚1åUBVÎã:gÂ2ä+ê—¶#ş’\$£q\"\"O(‘s²HPr”’Íˆs¥†GˆĞò¢_âv6Ìº3báR*Úò©2VİÒ´Tr¸à\"ÏËhñ(0©\0BğxxxR«!ğöPrâx'†’2Œÿg_/2ç/eÕR/àË.Rè’2¼Ê…	1 o±(P¼2Pu\$pĞ¯Q-Së1SğÓ2Ü\rÈ6„œÎBpàŞSÎ:sF1³J®B0©35sZ@ê«'‘hã°€Ê ]-Ë#3\$sÉÂ¹\$@r=(ïË8mâ½Ò™2âÛ9SŠ½Ò®P@O:\rÓ3íİ:ÄÌ\n‡DX\"ç%Ó-ç<á£/±@ü³È\r3-\"\$ÔM“ÔøÄ›ğšwq°@%\$¶æ¶˜è@¥ôA¦=,¢€F€\"öt\0ÓdTb!I”kæLcÎB˜\".0À‚ös/Ô\$üî‰@¬44cŞy\"IB„İÀ†K€Øk@OåNİÆ}Ğ!#é\$kôJvçÂ³	Ì‡àª\n€Œ p€ÈF3K\r«ÊyŒôçÃR{Ñ)Cãyd#I1Id†\$‰n!Bp\"ğÉeÖ­Åz²NÀòwB6iğB”2>dFD¬àß#*ß„ÓMóFr# Â²æz0³ŒÓ(‚[ePy´ø<ğD2¦L%h ‘BÌSdV§\$†ä€éôœĞ@á&/¶7†0¤?äö—\röò#RÍS„iSã‹T0ËIÒ4·uN2•0\nŒÆ(C6Sn?óR>¢RÖ§UŸ\"è&MÆ¦'+zä*Rí†SdÌnK	fèE+x]Õ”nP˜¡yğ|{'DH/f‚ômÌ.˜d‡\npD¬ÀÕ§(RcD€è?ÈÂƒ4.ƒM&-›S’cEé‚©PÖ]Ã›^Õ<MÏ“T¢ü½ ïf‚	’M ‚ğÅ´f\$- 	\0t	 š@¦\n`"; break;
		case "cs": $compressed = "%ÌÂ˜(œe8Ì†*dÒl7Á¢q„Ğra¨NCyÔÄo9DÓ	àÒmŒ›\rÌ5h‚v7›²µ€ìe6Mfóœlçœ¢TLJs!HŠt	PÊe“ON´Y€0Œ†cA¨Øn8‚Š¬Uñ¤ìa:Nf¶¤@t<œ ¢yÀäa;£ğQÁŠ¯˜%jĞS{Á[mæÔØk<ÈŠ·kÁ¤è\n+D,™l.C‰·Cq	Q‰›îÑ“±¹ˆ›Áˆ¦L±¾Ï:N‘¦3k:ä³V\\¹W‡–eÆó]İˆÛZ&Û-¦ôÆi±qã|£·hA61T2Ë¬ÙˆŒÄE3i„õh½Ç“^`òb»åàç©¦œ@1¸Â‘‹CŒH˜Ü„!HJ„¢„@Ê9¢	 9'‰`Úå¬ØÔ´¨˜Ü¡Av7m°Ê5„\n:”¦M’¢Üª€QˆF% Â@­Ì6å9ã\n\nb“(è×CÊCJh90oZXb” P2ãlŒ9\r2X¦<§«hÚõŒ£’n9,LÛnœBD&ˆG0ÅIb‚49B9¹œ–*LÃÎ·/ÈtòŒ¼I›È Œƒl2©ÈHÉ*h·#„LïÎP@ÒC,K	GA`@9H¸Ê3¡Ğ:ƒ€æáxï[…Ã\rG¤)\0ÎŒc˜^8HC˜îxD£‡Ã²Y%pÌ=£Xã|‘\nËˆæé!mè-\rïÃİ>ŠÖÜ¨@P 7Ck^79\rëÇ·uáy6B<¶h3lô¡.×ŠÃ1g2ˆJ2T>áøŒ><â˜€Å‰‹ûÖˆ£€Ê1B¢â	rÊf:QÈ ·Hˆ“C,´72â±†^À‚Y¡Cpßq[µ“à#£p×%eã>j3Œ:e»€\\ PÖ2EiŠÍ2!µÓ9?*Cƒ\\MBbNÎ‹kå-#Æ:Wåú\\ê9/ùî!%Pl]îÈ=bˆ˜—4En=ZÊ;p,»7³l½ßxŞnEÃ”#Ó±Çß—¢}\0LX@ò:&¿64s¯_8T½´åí:.YBÖŞo\$.7ÉKĞä<¹!\0Í¤îS Ö›ÅXª2%)àèì	#lËˆ£Ç–ûtbÜ7×Äx!tİ'QÖóà£„hê9çõE˜;.òR7‚Œ¶Å´‘|Ã˜|'18Ì4Œã¬´ıÁôZÎš.\\oÔ†ä@øY9dÀ6\"0S*(–À€Ë STDT6—8šQ=5!˜3”H‚xdPéìÎ'a2K	Éâ|-4p™Ù;Âµ`Õ0z‡€İ‚øm‘!Êbª9›\\at0\r0È6ÃHls:‡Š=CòYbˆ±;D”ZÄ\"aº21AÀÃkC|59pâ-8¸¢Œ\"É¢ZN7P¢EØòlK²å5éäˆ‡c–hŒùÀ@„°ÈDc”BPéÄgê2&&Pê©•Bfª±W+d­²¸WRu^‡%~°Axd\räUãË5””(iaÀ×¡÷Ú¶_ñ&Ìì˜¢”„Óä³&ÅÅºGØU4¹O)	'â\\† ­CqıLğèĞ‰ê™æ´–G%I3æYvQ3<*uS(Õj¯V*ÍZ«pî®UÚ•²½aÒ¦HnYK1ä‡dÍÑ£ü˜…#¢†QÕ1Œw´ò\"˜E	2˜áÎ€Ít²¼ÉYn|SeP3·Öm‰ŠŠ\$ˆ ·%@ZÅ&íba@0ÅÔ»5çŠ¡¹¥! ¡ …¤5±z££²x™çˆè­i´§éÁ\rA¤‘cHA‚\"´†ÁB\rPe“a«’«˜¤J¤qÑ¨È\0\0*Êğ«utØ‚‚\nP²w!!©°Ö~‹±f!á”3Ö¦wO‰oCh.DR‚dĞ)›ÕbŸÁCSYıQbA•!€Ä ĞØm/å‰§1z5¤D'L÷ºz„SyKH\$»Ù)7ÙÙo9„Ì0¦‚4í…!”ñ\$@´Ã“â‹¢f#4(ÊH‚y\r‘Ù¡ƒŸoi&4ä©Ÿ’úSQ]×¤çœVÎĞ´÷O ‘3e\rÀ%Şp€j„E½•ÅrÈ®‹Â+R\$òg“˜Œ\$â¼š-˜ŠOHÃ\r8YÄA2Ó^ax­ÄØœÂjxS\n©‚\0´ÍÔJ re:«Ğj‚he\rû?‡ôNy±6ŒÕu–gq\0‚¶·!M¿Â<Sm¯´ˆ€Š‘r3IÃk´gá*W”IŞYÑ#qÉ‘\$Í'‰C\r!ê¿ŞK®_I¶&Œ1(Âå>ä\r¯]ÉÜ‚Ü¹_Œ NN’9\nĞàÓ3“•pä¹…´ºWËi-¬ÌÄ\\ó2áS‡„ñ˜H\\„ÚI#y/ô‰º;äÅ\\5Ì~›®œ„ÕÉ§<ôîzTIÜ¬[n2'ÛOáÍLåƒ¡zzÙO&CùŸ¨òJ‡-ÁÙ¹šBzÍèv3	—*”ptÿî¤\0­ÕÂ­hÚèÏÊ>kâ†”Gêö~Ù	áŠçBÜÃ¨ó!ä\nU¾c’rNÉéë!'<–Ó.õı×Øğ§W¹¢E‹½”\rÔ3¤âæ¹pJ	>¤]à™È[ƒ›§=¤ˆ’”¸ ²İ†§-ª/®;ºÛÚ;A×òC`z\\#3kãD/·\"FÒw+.| á‚ãs0µ;è£¯—	iæ%‡=”K5ÒLKšİz.‰td1ÀÙ*\\á2èzt—Køê‰£‘òWb*z‰g<ül…830ÎÛ\nËS#§ˆçõÑÈ“%˜´„–óÀP*†\nuò#§-Iî}`[rÊcgNYĞô¾X¨/*ÌVH5€ÖÆA•2cÍ1è¢àuR.éÈâæ¤ş«ºy£XÆxŒ‚ äOóîÑzC§éá|‘õ:6;X¼ñ»Íúşû'í\$O£içÛ½#Gîî”~s+Ìˆ±_‡ıU3Æ‚;INô‹ê'#&‘1U/è+=öŞ›ç{¨Ÿù¾?zù>‘Ü~ÏQûØ‡çppëùü² ù¯î]Æ-­âlÅ#o*EmşÈÌàÇÂ‚_+Î+Ò(Àæ4®\0005Ægâ~Çæèâœ±¨&`Ş\$@´\"düÊåÚ)p8Ú	„è.`gPÊÄÎ_ ¦øO¤`€bz2§ÖÍ„\0>ìÔ\\…ÌrÊN¬«íM©t7d¸Ieº9ğ–3ƒ&.àì9%ô`Ã”÷ƒ”lÜüd'ÆõC”~£rã\0ô¯¢*BÂcf|¸&Ã†&pÂäk¤9M\\]-`^pîİô~6ä0Ì™n–‚pÚ ÌæoC~.jp8ëÒÍFtgˆjèRhBà.€Èß£(âø\nEàäÂr¤àÈ&Q<xŒ\$.lòA)!QXê\0h&†.nT*p÷|úc`ÖfLSNb*ò Ø°¤¸ŠFcììi‡ˆĞfÌôÙEŞQ¢XiDvG§(Ê°ç®\rPumUe\n ÔfğÙ1´ÖëKq×Pí1·±	Ñ\nn%b#Ğş6F{':õIî¥B•2ˆÑíà´/b>fv¬_#ŞÀTÏy!Eæ^o\\úìüöD1\"Bï\"’OB+#\rY#LÓò:öür\"6r'r*&2/!1\nhRZr¯°ì²ËlºèaõHwğüÖ2N„£Ÿ(’s)2ƒ)’‡#'»bg€Èæ°`w*œ\"œâ@Îëd|f~%Z'Êˆ¼Â`n6.\0àTÂ*nèa-ŠÎ¦B:çÃ,‚Z´Â6kî¹ÏÆZ Üågrì£Ü°ÍH@Òò¤‚¡	l¥*‚ËÁæòæa‘ ĞŒ>åí´\r-.ÆDd…Şj’Ğİ4R3’ãÂdcK¥ò\n\rÅ¹ ˜_óV,Gˆ£'3Qlx©Ã&‘í'‡7Â7r«s^\na8rzNå6â Ş2ŞƒP>¦RAfH	h\nx‘0_M6DíôgãŞg£o\0Gi&RG²ñ³³ÒvÑ9Rs2c>Q8ó_32_¢6wf”:îu9i\$EòéNã?çy@T:×\$3Ô_,ò}Ñ-‚Şdè4wâfZØß³yC'C‘İ?Jé4ACqé>“ƒ\rÏXO¤WD#±A®˜OÔ4E±2‰7c`\$Tq*“e”Xçcpdôd×rÜè¦péóç(´==ôèéÑ87IÓ³J—D‘?”„é´’&%òP´RO=±û6£L\$c#2ŸLî§LS[K¯@sü-î¤ësé³M¤ĞFä…7³pŞ\"Æ,¤ÖºtÇI´ÍP.è-5	5´×Q(”áLÒ\r,°ÎÁ>ì^_H3’ÂÃŞ2ë¢º`ë<A·ÍB*5BwF–môø-‚Bh×T\"#U£]T²uTóÒØbD	b ¹Ç¾nì*fÃËUÁ3•B‡cº,ÏZúÒ\\\r¨ŸUu”''a%•'’_Z/£Zu˜ú’vø²æåÒ\r€V<Âtllˆ’òm*BvTÅÖL£@Ô\"tZ„_jFgòø:bØidİ\"Z\n ¨ÀZ¡5¬ ±0Ù[ïcURSa ä7lÉV<ø¶ÿö!bOÆú¯…YõÂ å\$!‚ÿé¬{¦Œz†÷„3\0ô7¤FC\nƒ8	uéÂŞ-¨Š†¬T.8CÄA0ÄKf0yÍè©Â<\n¶Ãÿh¦X&¤üÙÀB„D<€†'rYÁ{j,d­ÙrSdÎ0OG–¾õJ&«­0‰±lñxˆÂvY\0fm¦÷l{I’l¶½nöĞ‡`àxãÚ'0×bvÍoÕÔj’&¨\\‘Åì7â2@\0a5‚5Âp'Srj­İs‰Ã`ğcÀ¬&*±,Âz\rã\nGt€ó\nz3‚ëpPÔÊEÆDô¡vÀ‚\"¯{p£à.¶dg)˜Açˆ'mm\$ÓbˆIÃÔ§XÒí22àµn6çvÑËdåİ\$Ã0S‹ÀH\"\nA`"; break;
		case "da": $compressed = "%ÌÂ˜(–u7Œ¢I¬×:œ\r†ó	’f4›À¢i„Ös4›N¦ÑÒ2lŠ\"ñ“™Ñ†¸9Œ¦Ãœ,Êr	Nd(Ù2e7±óL¶o7†CŒ±±\0(`1ÆƒQ°Üp9GS<Üèy8MÁDYÁë†ÃÎCğQ¼äi3šMÆ`(’n®ĞN†ÌÙ7”Œ¦K…Šîd9°ÔÇKµâ€ 9b©G(ÙÎm0Ş/ó‰‘ÒLg4`éc`€ÂtbÆI‚-	…Şï¦Ëùº6G2›A[‰!¼Î 3[˜œ^C…·Ş7{‘ú«âj\rØª7,Úm±ïøÂ™Àå¾¬ÖÌà¢©¸Ön7è3~şPDÓß3]q¼Êsz58‰Ã„˜æ;­Ã\"6­+\0ì \r‹‚Z¡(#\nŒ6¨²h›¡IÈæ§ê\n0Õ¾èØœ‘»“ŞÓîk~“€P¦:&Lr²¹1Q0œ2ƒ´j5¹c{±\r1pò£7BšoÄĞBº9.c°Üƒ\rè´¶O˜Ê	råŠ	»0…\rÍB&¸ÉâÈ6®J@Èû?Òş¿ãÆ1¾éğÓ5ÏˆÅ+¸Ò:\rxêÔ0C X”(Ğ™ÁèD43Ã€æáxïM…È¬Ğ…2‹pÎ¨|9Àp(^'AğÚ·!k“‚93	0Ş7xÂ#b³67ã#â\nÊ*	£Xè:ÄÆÕµ­’fYÖ‚;\r#(î	ÃËPÜ¡@P®0É‹Î‚„£ @1[Ã(tİwj\n%è›`\n‹¯z:êö™DÂ\r®ãdìL/xÊ3#¨ØÔË ë+×Å5€ÈE”4ÖîÈÃ~Ø`è7\\Ñr^ñ²Ü9ÇÍ\nhî8K65è´°Ï÷Â†–PÏ›	ÈÉ¹XÎh’¯‰˜Z9ŒlÌ\\(‰h×Kó]¨B¯²{yjYíbaJ©®¹k ˆ{0	îôq²·#¨ù&£Í·\n}°¿®+¥AÍ14Œ5Ácrk	\rT-Á®Ãkü9%Q0ŠñlfÒÎé\r›Ş!EÛˆ¢IĞ@‘AômZÎÙŒ\"˜Œ#Ís]£}æuº03Ùƒ/VCN|4Ê¨«âÿÜ­Ğ‡|…óŞ<2	WpHØ˜¢ñ V4LÖã0Í¢)rÃœ:Å¢ ßËãÈ@„?“œê3aÁÆ¹t\\aó#8Â¹wW…?AŒ¡@æ\n^qÎBH(¿’”ØT\rdœ‚S±¿LÊ|›¨°Æ­É'\n4(ö¤” tRÊaM)Å<ßAr¢T¸¦²æ­¡`\"Ğ¸Ó®gnFÒ2¨y†<¤>z.é¨ ,›÷ƒW9¨Kd0¼‘²:Qƒ“RJ!•¶¸zĞÉ|AÊ1G)@¥Tº™SaİN¦xQ\n•+ÈyD[ªµZ\\Qa5Û¡>\"œ'yYšcPÉy­\"Æ °«C2¿¡Âuy‰¼89Ê]R5!aÍŠVÖi I¡4Á'ÒNºÈ\\…Vgau!'›ßR¨}†•÷”ü 	,šl|…°cD˜CItCf4¼¾pÈ¶:W.òö‘gÎˆ‘-%æxÑ\0 €-|\0™¸0@\n	Ğ)(DàÒHLc¢Cİv&ÂN.bJŠNğiná”®®§\"~2n.„L;˜26C8yf†÷%£VsH’Cd†8÷@¢CÂ…h:;¥\0¬CppPjT(…ÔÃ@ia¡Ï—)(%Œµa¤Ö{Ï™öÍ@C\naH#ĞèÈyAˆfâ˜‚€º¥@‰Äx\"HfKÙ¥ÄÍ‘†œBÃzHnDÊA‚†Éà n‰<°’@ÃËÖ0‹©7Yş 12,M†c¾I ›}¤%1‘3éXÂ+´î…\0Â¢y/slæÔ ×SÄ[0E™:€ÚÏy¦ mB—â‘T&Q0&H\\ †”5™	pYÕ›cŞYÃY™|äHŠLcK^Sj\0µ\n ©r0T\n¨†8¦c Œ}f¡I£ÙàŒÁå!ÓœÍ€¦Xã	»%	á8P T­¢æ@Š-ÒJÙ0Td\$´q©5'„ËÅ¡ã¼Â™‘“òu	S\r‹z€_+èB‘hF\rH`òRc°SÒV2¸¯bp‹ú?gl•@…ˆ¯ğaJîMµØÄöØ›¨oN’Qè^‚ŞğÛñ{Yk üT§˜ÊØP³>hÍ0Ó0PÓŞåv%OöXqA:9tÕŠb\nÙÃ¶ì”*4“hvCHzJîÅÅ?Å‰zL`D;áÁïS€a\\~[\0æ LdøŸWüı·:vãeÊ\rÉK©l-§7›²+–.æ„·œ3YÌi#å‰jµãŸœ@K#,Ø&Œ1J]sé2_d3ğÕÍÍÁdåü3BÈş•&FZétx~3(ú,6hÑq£Ò¢DÙÎä’¥Ô»\0R]É1\$x`ã4ì`·+VŞÚQ¨Gˆ±]¨BHäŸw®Bêêp¹ŒPÔil²³>áÂ@•Ô.çWP/)«ÀÈŠb”»×Vå2dº.§Á©œ` 	á-EîC\$CĞ†[È‡À€÷l¾Ş£yï]Ó½ÊFÜ»ï~ÕcPZ™×hGØœ~ ^êğ´-wÈÁvèowN¼¹,İ4ƒ¾È)>4¤D‰‘S-“åUc»šZZù%43k·Dô9[°ä’eN\r\$ZËİ‚\\8eRğá)ÆÖ.«ü²p:Ğ\n	@·ÕğKÍÕƒ9›#–0ÚB–ù8’ˆã‘°‹Ûâ±8\ráÁ°|İÈSÇî\\Y-ÀœŒmyş°+ãÃÃÂpáŒï†6~ ¤w³;İ|a³¼€)WÒüBĞ—\$¿F¦±e.ö†‹eàq‰şE ´¸¹	40,^«Ø¼ÀçæØª‰[:­g´™LßkØ8Ãäô‚\nÀìª\0İ;³ÛÈ.=/Ø']í*­Ì\$0mø_Ç.¼ÚûœÌÁÇÃ	N4l–:WŞï`?Ë_<·tñ‘¸}ß!âÂ›sï\$Å`ïòm¯öş/Ä‡ôî/‚ZÌàhFö\$ÄÀ¯:&\0èàÃ á\ròá`Òß‹0M#Ö'\"q(İBÕîñk~Ò#¸Kˆû¯ÂóR_ É(ñï„ò&0¸VÒo»\0O0ĞFh¨†9ËĞæ¦»‚nI d †>;\nô4åôQh4‘ãJGAL5£Kfwç>ĞÀØŠP\rÅ9Ë „|8Ê†`\rœ4¬(BˆŠ»-\$¸m(Ğ­ZMk­\nÑÎF^¥n\\%Š[Oöşì©ë\0Ğ^ñq\0-‚óºb²[g\nøI«Ïú#q.D(¯‘‡\r0> .ñm!`Ñm¾ÂƒQq0Ûä^ö\\Ë#	\nÌ®•nLã.”\"DĞ;ğ“po‘‰Ğ01‘±#ø\"æ4ûQR@¾N‚ÌÑQ\\8¦y€rƒ¼ÃCv°G˜+âÂEÂ†p*¼ñ/äÿÑÖËÑñàpå±Bllü&±ìpQ¾üãÅò,1K¬ qçâ7±ĞÂm‚\$¯ÒÀÊÓ:>i@1ãXïbÂÚ’%\"ˆ?ú1âèq©ìÒ­=\"²@£ç\r\\#o’”ê7\"m>Ô\$—R_h·±AïÔá&±KÑ lRIqş5Š,PüE±:˜#Â+’u ÄØ„c\0ï‡*r¡*²„ÁÆ‚ËäqğJàQ¬B~o\$LÔ\$\$¢2ObºÜ­JÉ(PnêäQÂÃi¬BRë\0b^Òà¥ê‚ùéÒà\\	BßP2á®E1páPNÁÀ†F\0Ø`ÖA ×ÃtHı*Ëp·Ä;\ró8V+š\n€Œ\n\\ƒÌJ%Ì#mìÜÍğ)Br.üä3b2jù6«nñn\0²¢”’&,+§*±ÄŸ1Ê%dDÊ˜97óšI`Zh“2®,şã\\(a8OtáÈ°ÇÈîE†0ìzq\0¦Åä®ƒ#ª	f!bd×,E+ìâ±Ï~¯Œ¬±F¦¹ñ³ê)ï?'¶[Ï1>l?ìûãPj`à÷súòd0ø¤ó3èC4AJ\0\$Ã0A§'³ü¶ŒÚæL¸p¢!“‹@â8\rï<mï¤gé„÷®€›ô]+,±ÊÌB%àì?ƒÆm44.‚‹)KöG€‚.kæq@&0“ö1€Œ¾r½Æ…#Jô[Ä¡A¢Ä©\"nìêJò–¡bP»íâ¨òØE¢\r@"; break;
		case "de": $compressed = "%ÌÂ˜(o1š\r†!”Ü ;áäC	ĞÊiŒ°£9”ç	…ÇMÂàQ4Âx4›L&Á”å:˜¢Â¤XÒg90ÖÌ4ù”@i9S™\nI5‹ËeLº„n4ÂN’A\0(`1ÆƒQ°Üp9¡ÇS¡ê]\r3jéñPòp‡Šv£ ‚ç>9ÔMáø(r›Ú¥`¢\\\\İm0˜Œ¦Ãd:Ib0œ±F˜±¸Eµ˜kÉ\r>¤l5%”Ë\$»ˆ\r˜p€×ŸŒµ#(°@d¦œñ¬døôuMgC¬®M9c®WÔ»,SæByÂ©ºêw‹ÅBVG'•åÅúG(VênÒBh:Ü6k9qèx¯|œ¹¸éò|#H £˜îÒ!Kˆª71CXÂ7>Ép@##lhä£©©¢*‡PXÖêA£’‚Í¬ª^µ€Â9ÀCxä©¬,¢fÏ¡èk¶¤2‹{Z¢;‹L‘Q¢” B„’H-0+,š£l8º‹NÈ(¹£s^:<ÔÒ@Pœ2¬®Àä5B8Ê7³\0002Ç°¼\r.ÃËÖ6®Ipì—,1ÒÍ.ÄÑ@ï“k+ÊÀP˜7ŒëP>Å1Zè¾l°‚2\r«Tê»Pùy¶íh´:§HÌŒ#ªØ44\$67<KÑªzô:6ÁàÂÕ9#0z\rÀà9‡Ax^;ØrJ°ğœT3…èh^8Vøä2áˆM#C¶\$Ã4T•H(’ã|£ÍÎ”’Rä:C«†:»pZÌ›®\"£XŞ„\r#¬çB²š;ß¥%şòKÃ(ë4#š*=B»\"7:¬èJºˆCÊ,âá2‹ ®‚V‹KpàÂMKìÈ¿ë ŞÛƒ[“•P\"µ–ÖLJ4 ±¬ëB^é ‰B3ªá7\$3§(ÎŠé,;:ºL³x¦ŒIºıiê@Sõß´ó¦ÍøÜ3ä£(ğ:\r—ò:ÿé&lÆCø3pß¤ã9?lØÍŠÓ®İôŞ1«¢&¢^SŒƒ~½²¢ùô.4ĞPÄáFN{¤•`¸?4½ó‰sÖŞÉsuU\"©PÙ6XŞ²RÎxÊ8á|ƒ,\"¹)º¡M‚HÚ8PBâ\"Wá2ÜÆ¥°ò-ÒG¢åÍŒ V‚¸Çl9„µ®Ãäş:èÍŒcZ:Å\r×%Ì’{Ã˜}Å[©½è2ıÁò‡îRªˆQÃ)ÂH!Ùäd*z28-\"ãZjMÁ>w`Êæ*Şä	AÏıC\$ârB¥äë\0Ş¨Ãb–\$1&ØCL²Ÿ\"5æå¼8l\ræè(uhVtMP½‚æ<‹‰ñû\rífóRG‰ùc¡4µB|ˆ@h%¥¨•À\\a”\r†¡ÊÃ˜vO¡ñjˆ1éDd´–\"Hr‰p'½ÄIâ©•`„Å°İa\\-1a‘ÀC`ßÉ	]	XÚ›ua‰ò“Y8‘@ôP[ìˆÊÙ\\Ut¯òÀXK;¬e(¥–PrY‹9Æ†æ D–¨>>+ü‡‡pÒc[)!À…üšƒ(Ùƒ8sŠ•’:LĞn6Íf8<ÓYg(Š=ÂLzÃ-Q‹H¡\$‚¦:¥™2m[­©<®ÕètWëa¬U*rËY¡”¶£*^e‚Ö~Nø8ÖhòÌ6ğk&ŠCM²M%¯p¸\"TÔŠ¿©ª’D¦C¡›˜dÍ° €-\ndz|*&öà\\HDÃ!I\"Üe¨iZqìşÅ©\r\"’3J¸ú§M‹}†Ù‡•(s#§¹m\"Ã\n¥;0Y³šÒÔPI\\))Æz¨@¥0è¨Ê›’æ¶Ò¥WU!à ¢’~PZr5rÒ—„d‹£€¢Gì4ÀFz«\"€ÕÀ¨'šL	•læn/Š‰ˆk0[«~Wµ\"H^â‰&Qú†R\\½Ú©?IÆa³šÅ Ÿ”¶˜or‚\0ª‡©©x|¬ Â,IS\nA@ŞkÏ-‹–43Æè‘@ÉğF[áÔ…­5Òs˜QBkä\$¨Ü\nêJ‰D]°ê”™IÊ’Id\nB½Mã6ŞÒ!€#ÌÔpKƒA:/hğ+èœ…`Œ<§a˜ş7‹\n¯Z’R Ót¿äÁ¬™DÒyïÁ¹'Ô\n’@ Â˜T¬şZ\$Ny<ˆÆÊB¨é„IğG'\$ìÂhåV+Áç’C\0A}Tr8D)úÎ½,¬¾'ÖĞ[ ÃÙT1.Î\r¹0ACPxT\nª,¼ly¤rhi:‘‡,ah2A‰¤#30È‘h¼w±”Ë*_‚u®\n …@‹œ	 E	;¶G}ƒ\niKÚŸ×¸‰âiS*·&À]	¨ßã:©¬&}š>Õ÷n}Ã]U)ÁŠØÄƒq\\ªo‘’Õzcb}Îr,ÔiYu \$c]*ƒNå—¡‹2(…'­€™ÒbuÂï\"¨€º&¢şÁÓû¢fQÒ\0[YÎÓ€(‡şªÙÀpCbÀmÀâbósiÒ,•}ìœTN°x\nAA°5ÜÇËjPe]„)’]At²fÊÄ8Ÿ\0Ø¨*»Ó9\$89¤UŞ¤{VxSsP¼‘ÄMh®ï’¤ÀXìpô73(÷/âhKpÜlVuƒNÁs®dZğæ~ØªS†€(aˆG<Ñs6h3y¬ÕiELfÌèC/o¤‚ô£f†õãĞ\n†¦'¦MÈéÛ\rK¹Éˆ±uAå6°ºäC1Ú‡¥©2;‡ÖîÚ-”P&…<±CLvúÉÎ¡P „0øCü-	1ckşPªûÎD_2!ÊŒPpSÉ³Á6ö:Ê«a¬=Vi\r1ÿğ7ôŸTš–fêi¶óI¹‡Tr¼!<ã>SÒk_N/=ICóŞ³Ğo_•Ê©ä=ÅÚãks†£Éú?O©»M/^ÚOz„WØï’qÓçÿ£\"b×¦ú¾ãëïŠ˜ruÏ÷¤øÅ6BÍúHÁ)Ì;İn3’‰ÉôŸ&à,&ÃZ˜Â<!,şE†lË„ìOêCtËÆÉÍ¶GÊ’üââ,B0B\n^®JÏã,	ÅèAïG®2Í&(\$Tì€˜'GPREø;£\$ªoÒ4F\0îÕ¢|˜ğT*EĞğg¥§àÊsnaäqÂÏnäXyEù	 ßãÉ	­Ú'Ğ À°‚nĞ†äM{ly§F„HÓÒp+{\n£Â9©²ßÈ~M†l•Fp-‚2#ÆØiÇ°{^Ô\"/­H-\"€¤šQc#Æ¢.0ÈĞ¤£(j&\"-^å¨ #°„ü®Xm@ZdÃş‡T2€ĞN†D„ã&mñ@†\"CpİmfCp¯-cU¾I§ØAcíUĞŸMS0¯P´ü® to#%z5#§œydY§Sğ¿FE„\0¿…L. ¤uä‚UĞ®üOÎVtÿğŠõÃö‚\$`§a¿O­VïÖ÷ïb9LÊu,Î\$†7BY°¥î„ÍRP“ÄdE‘ö\r±ú!Qş1rú1„X\n&1€ZIà@Hhæğ8¢r&!â\"IÈr§\"&MÀè-êX-ClŠ´E8íLm\$\$Q@ûÄI ğGâ˜ÿ¬°µ¥r‰¬L-’V@Û\$²€ÌOĞÌƒÒ1nt1`é\rzçñ>&n¶l®=ã,`Mõ\"°±p`rÉĞ¦\$’Ä`‘2Ï,nòxgrçw-2E‡pr2ïÌ²òë/°¾ï2õ0\"€æf/gu0òæ9ò®Ecê! 	@Ë2M0¨@\0æüé\nìòvuÑß\nÓ/\"IÑ¿4Qw!·4Ê¡-ñ{!ÆÒ3a\r~\râÌƒ·c,hÄ­6SQm2°?7æLS§¸\nGĞ}Pâã†BvgjRÉlH‘£9Â:]Q:ÆË:0³ó¶v“¯6ge<S»8’]Û:ptd³Ó0r/Ó‹7SÜx×£,éÇÓ,Hä¢±Léqe53¿!«q@RÓ>\$Y?D7>®ê£· Ma-fJê³;ÒÿB®°AÓ³#IAô/AÔ,AÓ~J‰Õ6#/0Â\n,NìOrñBr	E‰-C‘«@°·FNïA2à\$€Dâö“A4ôR±â\nàÒFEâ™ c³jØ+3€Ş\r ûëIªIMJJœ‡Fºcª®ÀÍP*v5s>c§ÄH#^%‘Òø	ÇÅà\r€V	hS?c~IÃ!è*ò¸Ç@®¤}&g¸\n ¨ÀZ\\*V7BÔ\$‘ëó±ïäÿ®ó±Ì4Qï\nR's4ëÁĞœy‚4#!Oºç|æƒdİQ\njÈO²OL!	Ø|ÔíUã¾5«òŠø#ÂH	¢6FeÒàc,	‚MŒ(dƒD\$ØLÆ\r£´íâ‡I\"¢˜ë<QÀPã\0Üd.4?\n²LtB‰c•T#[S…\\nFÕ~ûÒò\0PˆäÅZÍq[LÒS]õø5¬±-¦Bˆ‚|D•Ô9å %Í®lå,Õ\"pŞ{æÕblXM‘ö9<ÂôÕ#F4¢ÌØ Æ±Ñä‚R­Ğ×æü.*v%däŞãdZ75¶5µº­5À\"ÀRåé¢FC@tÄàÆˆkâ®öŠ­6qUÜİÏ\\ÉÌ\r-7DÉúAd§ä#§Öà‚DÀ0âÔ"; break;
		case "el": $compressed = "%ÌÂ˜)œ‘g-èVrõœ±g/Êøx‚\"ÎZ³ĞözŒg cLôK=Î[³ĞQeŒ…‡ŒDÙËøXº¤™Å¢JÖrÍœ¹“F§1†z#@ÑøºÖCÏf+‰œªY.˜S¢“D,ZµOˆ.DS™\nlÎœ/êò*ÌÊÕ	˜¯Dº+9YX˜®fÓa€Äd3\rFÃqÀænÏFİWóûšBÎWPckx2V'’Œ\\äñIõs4AÁTYt•	‘¡qPe<“¯«]bè‚êˆ‚³¥n´åõ“>–æáùZ< ³’T•ÚÍu'a+“^qêÙU)q‹u+4%¬Yi?gm¢L]cÚ\\ôô™¥Û3ğddñ˜ßv9ªÓ£=_–ÊÀğ¡ë9\"ÅÊ¡]\0#-RNÊ ğ\$\r.Z,ñ1Š\n‡;KÊ*¥&-ê2ß£ZA Ğİ²„”Bh{é8Éë’ŸÊóHF)ªz¸ƒi’úEËÁí´èÁ¹s9\nJZC2áœ]™är‚ã4lr’ù%\0Pª7\rcpŞ;Á\0Ê9Cxä›ƒè0ŒCæ2„ Ş2aÄ: ƒ¨à8MSàá9c¼Ô2,å9'@„¨G1¬zR“Éh“ŞÅÉjÓ0û\"R[Î)oÒ„ %pâœ](K»æ£¥k\"Î´­izb­®mRŒ»­‹ÌÇÉj¥,‰ ÄºšÏ¢åºŠSğ¢Å*±åŠMVqÊ_ Ä¢;ò]PFZ©•PÓ¡–¡£/*\$ú5îœQ±ÅŒ‰YÆt•6Ì]:Ì21!Zo2,ÖËwuäÛ/Q}Ar,ë©Îıìg'…ë’^ ×a§»èÌƒŠbJÅ—[Œ(˜Ø‚2\r£Hİ3Î³¼ó=Ï³ı#Ç<yPÏšN³tá9Nƒ¸Ò:\rxë>!9Ğ´8XšHĞ9£0z\r è8aĞ^û\\0åTÎMC8^2Á~—¦C ^,ğÛ5N™PÍ5\r³pÒ7Áà^0‡ÍÊë%—xœ_;òc‡\"øÔPX…“áÄÆ«†|°ïc\"”œXÿ6”o:ª½İQ\$.j[ØgrÌ_0• ÄïO©ÉôšJX®0Cvt‚„£ @1# Êø¾?“<bªÄÁ…%ÛÔßWcq2]Å¿\neà¡ëZe_uxÙÊuèÊÄ&)ò¢‡|µ.å™Í×ß)¾¢&Î‘3È€Š•ô”ÂÄ(x\"Sş-ŒƒäIŒ£%\0ŒA7EÆõ%±\$pDÈ Ù•TV¼II{Ìq¯R¬‚ó„Çò|S”ñQNÌ¤’“ IÕÁ®BN§ŠÆyX£ù!¥	Ù\0@ÂˆL Ñ~¤·äº‰jD…¥½S>çÑ;¡uƒ9„¯%_İLa}.ŒA«\$øàÂú:ë¼ğ@2¤²Ôn<Ñ1Ú2\"aĞÜe‡Xğ,¤«ÈÚñ0˜¡BX\rœKÔ†x˜,„¤îOã8-&#4£éÇ“Ïâ9‘w¼] !t‹Ğá„@„ôcùæ Ï¸ğ8“ÿ‹  \r¡Ô9§Æ¢İZ t¯š&W€ƒypN›Kğæ‚€Á¤3Ì0Ë2ÁñcO,ªm&ÀÒÓ€lN’å5&`İ8gyœ²ä2‡‡”™Ë€e\0Ú}] lÈƒ	#^tR2›+Ìü›ÚÅÈsIU¹úÉÒ]%Ö!©\$D¡”%…>ZÀ¬”ÑĞuÅV6«tQ\r¼y¡ÂˆÃææ UN5Å¢â+Ñ™—/ñ÷1€M‚´rZ’‚/Fa}£¦¦zEé)v¤ç‚WBY*¥î@ÛS*Mh­8:'v¸šzFÅb»u1µÒÄPÏ4\\èÙ÷ÔÉ*€@PT\r…0'–ö¼g@“²–VšxcA¤22Æ¢›Ujíe­µÖ¾ØC»cl¶´&ÔÛzvœáÑ¿¶ĞD­~\rÁlq/kk\r]*|I\$<Óè¢ÍQ©M*Û\n!TÍõ\"Ò†\"–qÿ2\"Å¼M.ØTUU-Í<¬mV Ôš£Vk\ri®5æÀØ›%†lí¥µ¶ÙÛ;ç¦n±)ÃgP|Yò;“`ı¾W\"Š[›DXŸ)ãÑ* \rE±P¢\\\"\"Ç¡‰3Q'Lİ¢óÒ´]*B)×µ)sÁ•ö~ªÚ’=%yM_­l¨„*HqzM«Òtf¶‘À„cÇNÁ3×ğÚ^0aÏ*À0êÍ™Àf¸Ä6ğÏ7D\r:NnT±¡ºÒÙ<Öz.\"Qâ¡8¥¾ˆh’Ğ\"m\rÅ’>~Õ\"µ¡ĞJç‹gÄ\\iJ¦ …Ú±ªÀ@@P\0 ²—„è%,.9O\"ƒ¨¥)6š!¹•†;IjòXoiAÈ4‡`Ó8ƒ>8iJm²ğŞÒ1‚cÇ6¥}ğzó‹'îB6dnx±Å¡3·”òÒCšƒfà‚ndÍxƒƒGiJC7\\Hc\rêj5œe’õ¦P2ğ2–t ª\rQìE¦yP”òÄÂ˜RÌ)‘Rd•.ä.dz¯êÁqH0¥.§P¤¹c‚ÈJı3rºsÖR³~„Ï™^‘rh#]k2ñ#r(¢Z£¢*ä0Şß+„« qr¥‘çsGKp1-|*ŠQ»ƒQ—WT'ìµXVÍbQ¨ÀÆÚ³yîfO»Ò¾´ä§8’(wõ”:rïòœVç!8P	áL*nA8¬â(Gœİáò2öÖ’s<Ššñc2ù0A;dmmDâ\\ÅßDœ|¼`g1×RRTÖÁëŸ©‘ÒªH:V>tÑÉ)õÎT¢4¶V%µZE\0˜N˜A €#LõnÒé‰”NDhoM37\$(lÚŸïÍÅq¹¬¸Éê„7ÍÓ€*Åcüà2É'D‹…„'H±€\0„#Ñ/ìKAö£:×¯!œ&H:ãÒ,„B?~¾ÑÒş_\">¯Ï=* ­º'e\"öØ¶h¬D–ÅHê/§ÙI+z\0¾Ôöçw÷’„°…ÖÅó¡\"wìT\$³ø æuƒHsÏîôìè4á¡­L2îà‚aœ€\n**î†KìBÎä_“¢’.ä XÄ(ÄïÂg'‡ÀĞ([¨è”í²éÈÌîlêp2Câ¤Şâ€Âÿ¦v¨#oÊË.@ÎnŞã(§bx6ÆI\0t¿g\"ñMûîê«\"VÏô,‡¢­¦2ı*âİ\"JU¢\nù'J†¢Jci¢õÌX\rÎ„ĞD _N'ˆn¿úŞDNümô‰4Ë§à“[­\nwdJ ˜\ræÈÓ@à\r€êÈéà@æÊ Êm€æh è Í®•rìDR^Î©&@„–Ã~ªF1gb‡ğüñDèqJGÉXD`	 ÜÖ(ŠüM Ú[¢¾Ëé-Ğ½ãŒD\$­Å´\$pp‰%XÇüÜ£P&ÁG<#áÊ%Ã¢H¦B7…ìdß„\0æ¤–`®@†Ö€Æ\rb\nf¨MÄèÙ@Ëhh#ƒ‚8‘(tªµ¢À]±á/ÁÑ`hm4y8Á@4,bÊ :%,¤L*°|§’]N&‚Dw±l¦öøĞR‘‰RSæ\0‚.n2€‚\n€¨ †	\0@ êLàÒOhj„ôÓæbP\0äyEz\$ ğ/¤æâŞCå˜ô¨y ^\0y¬ê(6y‡(¬_E`7Òzå6Tã¸ìŒ\"Ğ,J^–‚Rî…*Êu)%W(Âì¨ƒ'b\\JÒ}*,æç¯#ä++Mû+¢b¦oKâÇ,C¤)/Ê\0.…n/¸ÀBâ‰’¨…ì*MÌ¬ÍödpA,äl\$RÕ*Îy¢c.®Ò³,ÂpwÓâ\"³11‚ceÜ·n53ãˆËëjd±¢7ÈêW’`îx(ó)/àî­Øôˆ„d.©¢¶!qZ\rÑh	º Á©¤„Õnƒ;ŠŒ*‚´\"Ëìî‰#£Pï‚¾Ó†ğ†&­LÎ.\r\n^©L_\nW\"¾-Jvó02ó¦ntàÊS^(Sb¥¯Z/ŞÕD\0=äjæJlÍS=„*Ôª¤q(Çlw\"\"ˆ 1h.H\"tÁÕBƒ&çøÔ3¹å·PáãŠÀâ@_GôC³h8¢˜JˆX*wEšîÇ2ó„eníÂ0µÔoG§x‰Ìà’y©HkHGãHşÊv‡¢2\"aIp*á0Ô®%KG‡wŠŒHÔ²•o:Dnc±x>\$QI”Æ(Ô¶#”»*T½ÄId,ï¬aî©MÃş<B„d¢±JXŠ:§‚¤©d~„Ò	´è4„	M1¡<‹R1/4¨Pú.Rø\"\$ô¢qQHûÄ…\")bßå/:”ëL*lŒã{ş[ÇÈ@‚\r€ÎMF†\rk ê\r±~ôúµ88m††´´lŒ\\sãH”ÁM…‚Ü0Xl_¢%/aIµ›Zã¿#(ìF”×Nõ¿Yæû•ZDëã\\´ÄƒT6©cS´¼1õ§\\Ó%Õ@qÕÅ•ÉNÕß_5åS.©UˆÀ¾S`ƒ?21ÇÔµè¾?UB55S8#¶.²ì)Õ¹I’÷72È­*ƒb=bM v+-òÀ¶2(Ö7+òó@²‰,r–Uâ‡Ó‡-g\$-ïP¥¾õ£Kô_›gI*vE±¸.]VS[¶m'oFïGV”õ\"'_‰M#C•]Ö3ÔzR‡îÀ?¶\\9DZĞo&2Q“ªF:‚Œ‡ş¶…e0£û[\",çèêæ5f&kqn,ò)TÃˆ‚-µNZ,¾‡Î8–Èz9möyCÁ@ÌèW6ğ iChñ<Áğ²èç6Esv­s¢‡g£ÁgğÓO´á ª}nò>9QæsÂOŒCqçV_V!0x‰´`Ñj_Zˆş§_g1h5íhvw§+¸S¶½_ö¥»\\beOw£xD(pŞ3¨—Ew™GĞ;h—ÁIô-7xtÕaU½2B¤“×|‚á_°Wz×ŒzÔĞÂÕ*¿—Õ|høTåz··€é€Hã9‘î)#zAˆ\0@øË(:Ğ€U+ë0Èš1oPÖ¿>,<‡ªÇFÖ\"‘·+<Ğ4Î—Ïyâçd¸LòW…M5Û~…„¢7d÷ï{5ıj7÷wükíˆù7·TX|uOé… ºŒÀYú”·©{L¸]ŠÚˆ#&¡x	ÜË”y‰ï‰ÔXpöİmØë2\$vÿoŠÔé\$–Âè®å?^·Íz÷EÉ\"¨ØÜ5Xázskˆ—‹_×vXğ‘˜÷}¸e‡–‰ˆèÕ‰8Ùi)ˆ¸³‡XˆË™XØòVXÀ Á?oÇ?N0ûy¸Wl97;”æDÿ`7ù˜‘\0O3#%‹l\0zèg1Ö\rk NLdm„ëQ¬i&¹qyvO Å©ŒŸMk˜QÅ—J÷˜ÙÊÏ&‚mW,xÊ›^³äW^ƒÀ”Xçb†ï¤\"úXbÂØg’›œ™ºCuÃ–yQlã•u×ø€ ci'x¡¹iBóùö¡Y©.*WëT¥ş1î½q˜•ZW”Z`2?UyaS¢A#º…ùßŠ8w£7âºXP…ÕÙ‘Œ É3Øn,…EZ1Ä­„GÔ!\nox€ƒPiD	íev?…¥‰¤¨\"q§sK§¶b‚Ú~`ºƒ‹ãn,å¡F„u•¦7fe®_§º@Vø:)8ïE¶_c²ã4â¥Ôu,ÚÄ1ö95rõ¬ÔpIÎí/î„Irª¸@†Ÿ`Ø`Æ\r“—JÆñü~Õ?€ır¶ÏLùY¤ä¸Hæ(sÃ?×ñ6æÁÄ6C6èˆúKR™î\n ¨ÀZl’ùJ6ò”ªVT±)A){P\$ô­Mc¢‚Ó0Â¾Â#½ªóJs/ÖüGúìÔøt´ı›ÈC\nñ,HU‰fÁ¤<½Úœ^2:tRUÊmª¡3dRÍûÚ›F\$6¿¤7†/xŠÆêOKo,ô\"Óº\$pÆd*º\"ÒqªN5sï®b&'½®ïJˆ&+5\"dèG1¨¹i,úòeA!‡aÉelE—¸)Xª¶æÃë«m0?¤+Â:£U±H­éli“\\;bpÖ£t.ŠÙAVKÂTµuœAXUÅÂÃœ'Å\nT§,ç¥G1ûÄœou{„Î%”\"ÑMwó_ZlEÈ 28¯ûğaûô‰3ÊEÇCn…‚R&…Šàºá\\¨‰tjûÜÃ õoÍr-t\$62Óíh^!G/¯_LÅDómÔVŸ³SÇòuªŠ\$¸îj9•v:nJˆ»7R(íÚ;âA…Ë@Pu;d¡\"Bìç›éP']3H½9«zl~ÚÑ\"€ŞÄÎñb·j¯µRz¿üî;°>(*9«üáCdµCCF\$` "; break;
		case "es": $compressed = "%ÌÂ˜(œoNb¼æi1¢„äg‹BM‚±ŒĞi;ÅÀ¢,lèa6˜XkAµ†¡<M°ƒ\$N;ÂabS™\nFE9ÍQé İ2ÌNgC,Œ@\nFC1 Ôl7AECL653MÆ“\$:o9F„S™Ö,i7‚˜KúÒ_2™Î§#xüh4™ìFd‘J¦„x‰„ç#&›Ì†›Tä\n ™ÎW˜¶ˆ2â³x*]ó\n*ÒÌ¦AiĞÄÎ)¦%‚³\"ÆáŒén6OQ˜TŸaÆÈÈöã‘“;Ë‹s­'˜¡¼Üt±s!999ºÊ\nèsx‚å'´Ãï[¹”S0¬Fy'ÛƒË’rfùN æÎˆ£’ø´¦£˜Æë\rãÈ‘Bcx11Èšj9Ã¢Ì×czó·Ğæ9ë@È‘Š@@3>+@Xµ¨+XÜŞBccÏ±({¬…	â¦ê(@<·ŠHÒÕ\$bq†]\r£+LÃ*<Ş:ƒBĞ0BÂšÅàP„ü.\0P¤Õ¼+ø2ƒ‘†VÊŒŒ-\"p„[	Â¨sß%>K+.Ô¹’è†ëL°ŠW*PŒ)	0²\n&\rìÜğ9“ªëSñc*##î7IMjÃn0Â1ŒhR2:Åáİ	P”2±\"‘ì2Åaãx43c0z\r è8aĞ^ö]+ÒòP\\´á{BÃÑD„Ià|+S)ªN6\"C˜xŒ!òF+Hn„ŒÀïjÆï²-+ˆÒ­ò÷4²L ÒË8ìhÈ²lª2ù)r œ:Œ©Ì¾ÒL«+W¼íÇA+X1*`‡TØŠ*ã`ê6Ë*âŒI.ºŞ¸‰#pÆÍä0²8:ÂÉqBì@àPˆ2Å¨Ø:³	€^ètúËˆÕ\$ ¬ËG+ÎSÛ½y&gE¬®ò& Ê‚{šĞ³°-C¥´*d™\r:õ70MûY	©ƒÄ,ÌTnŸ&fÉ3‰ ˆ­=¥.ò)Š\"`ä6Œºôè³·ÅåzP3}S9p×ÒÒ…8ú!³w_\"2¿ª.”Ğu58P³ Ú>Mºà‚ôpKW°k³§'`0Ó†µ{¯9	#m;\0Û/Ê¨ËKB\"H9ór£G!à¨*x×¶!.VV“75ÅëMH@KÈØ7ÛvêGêaö”°¯Tˆåğ‡ÑÊĞıÉfÿ·É3ç¡û±-?ÇÜ\r\n6Sœ&<ÆÍÓ¹ª5†¸â¤pTÀa\$a\r%>¢ğCÚr‹	«µ)²ÄbURSê…‚K›ğbŠ]–âFëàÃODæàœ3œ£Á\0Ã\$Å0¨n\rd,3\"bØ|Á•X¡É®RMKJ²\nÑš+ur®Õê¿X!İa©bÄ±–BÊ\rÀ½¨¨RáÁ>Œ§a²>È^B›qŠ\"¡‘v¥pÂŠĞÚ'E.=D Aª­>* Ö°B‰rÎ9 €”œRøgÃ€iR%”=Ef­b²ºWŠù`,%‰Ã’Ç\"ñ‰e6¨Ö‚Òw!À‰2ÊûúIBÅ”†¸¦§ÒSß!‰)¼µÒšÌƒ(b~4´Ä\0Äm›v!hÈ…”B‰i%)øÎ^‰	\rNÀ“Ãt\n_\"gÌÍŸòÒ¤1(—ĞâfHÄ†JH['5l)Ù­”ŠB\"Ô)(Ö8cæ©³îS´@@@P ˆh´MÔf\n	à)'EØP¡D†CK—í)!Pd:À9¹t†Ø¼»2ÊBĞÁÖ—aÈûƒœiÓÃ#Gà¼„5]!!\n!‰½Ó}€PH'Qí£tĞÈIŠ¤mf¢šŠåĞc81€!3Ì‘%² @Şß€C\naH#@Ü‰yÁ’€€+0\0ØÎˆåI>Deï•÷C8ˆÜE¥ŒÙ‘“ğğ¨Lœ7«-Ú—%yKÉ‹œBdUİ™xØPY è™ÓVåsñ=á¥MUIç\\™i«(dà ¦ÌYËLJ”%2dp‚ ¬)_²ÕET\0 Â˜TBŠ€Ï\nLBÔA&²U/Ç@ôEKQ'%\$¬„?–7:êÉ“3oÖ¸X³¬úz\nƒ6hÔ”ÃY8,ù–#hÅ7À˜.R‘® ”À@‚¥\nœv5)tPK›	Ô´A:nûå0rEä£+´ÛÂ\rç!*\\BĞA\nFbó„ ‚–0Á´1·;XÚY øs!0 E‰|²/ˆ4ë6Pê\0PO\r™ƒ4g¹‘ar?/vrj.\$•°=”´çÜ\\dÅ¢é’rFâQÃ UU/\"Ì¨ŞD›iÖ#9AÎ§\nğ2ŞH·j¯Û4&lİR ¡X··6.]Z@\nZÊ˜¢xŸù¼Oµ TÎ*°e0nÎ®v„P¢y‹ÓÁ–ˆ™çWq„\\nıŒÍh2VÛ›\ng÷7‰À×~X»Ç×*™p Æ”Tñ\"Äb“€¨ú`\nRäÖjĞ(kR\\Ì””Ãi¤¡²T×dŸL/fJSaˆ…ğ6€¡†#Z\\\$g«åy‘”Ï´X»V0&†`²Ä\\\\nÕ2íH%_\0000T{!Ë´—*ZHğeİ¬Ê‹›´ìÅ÷%ã¢ÁÌİI2Ğ¶>É»ÌT’ìl¥äA—Ç¿Iä˜Z5éq•İ*îğALM¡qiEµ›£3°CbHT\n˜,\$YÕ9Cr±\$@H˜ÂM©¸¹·ØŒP”ö(òÍ(obf³œ<Ö1 ™±Æ³n©PäWÍé/9#™'MÒDxßAH=–GnÏ:KÍé}5¤pœ|Ò<r?—„oŞ§Ëå\r5…s0°Ay¹wEÇVŸ\\©|¹Ùxí®Ì…÷‡ËétÉ³¨ö“ş¨zı-ğ;YWÊ,¹C'‘“9TZ¸ô\$øÅB/\$Qgs˜ÇàĞçäBª²tA{Ï“ŸR¯áió÷OFB­.8?+	oÏ+Ç,úZO	{ ©hbá!æ4ãhÌsc2áî<#\$œ˜Ì‘ùQK´‚GözQ3Ú‘Í~\nóÏ*JéĞûL‘¬ªs¿a‘‹Å}\r‹`Ü¯öÄxvBU—†J‚fMlä0”!cfm|û­Z‚øÜ/ÏxfÎ#\$6P\"i†ˆÃoøs­ûM.Í‡¾œ­œÚ&„ƒz7í€ë¨|+¢h\"m¯£Ü Øã\0€ĞÙ¤öcF8 §¾l†ÂÅğ43n~;ˆÎÈçÌbÌûƒşÌ¸ÊBÌ3bÄˆìÉìÄËÂ(ÿ*	¬’şoÇ\nmhrD‚>Ğ–A‡5®ÑPÈyÌüGûÄFBRÒ€ã®âê£œêïë).˜§é(êbêPêèÄrë4Î·È\\JªnDä¦‚/İJ€q¯N7Øş±'±x0ÏÄ&2Ä\$fBc\0çà:„\nZ˜Cªâj#cîbf5âEbj˜C>y‰\$EÈr­°µŒ<¬@c‘J¿QVÛä~-Nz‘åjIIèiD„ÛÂÒ¹I‡@Ü¿Éİ:ı¤à8­¾ÚpÚÜlnßQŠK-‡èÚ¯íq#	j	åÌÀ-%øØ‡ju±âEé(\$‡leQ3ĞÉ *jÿ\$Ü%égnâ§‚-2mfK˜,DªÃ0#m•„È#&ò1\$•Âø°Xvñû\rÇS\$ƒï’ü„I\$gW%rM±ÿ!B2Æ„Ÿ²l-,Ñ%CØmqîDòrÒòƒ'²c'ââcĞZg0M†r­Íˆuê¥2NşÒ¤v.İ&Š*ò©%°½'bñ*gdİN,(2Äab)RªA’Õ&’¥èãî4âÒäJ­Ø`‘QüAÖŞRğ«L8·è'.äÅñşJÓ\\“âMêßÇ/PÜ“iÓ+Ñÿ2MøŞÄM-Ã!.33ÌNÌlhâÓ442â¸s?\"\"âãá-bG5Â[3Ñÿ6SAŠ„ôD¼eƒçë\$)Vuc.b’ŒøÈ4\$ï‰&ÔPc²+üËS†5‡àBÅ®˜A:b4sù¹æ(©s¸vâ;Ñ4à†L Øjl^jkôgPB–©²ucĞ{â~#dz'#°z'¦ªä¬hâà¨ÀZFé§o4ûÎó¢Ì&Gv¤éî'BÎ!ê4/°ÆŠèÏM3€Ì\$¼©i­2¼Nã°´¨R#cBàç:uo9>ƒxr¨j\\‚P˜ñQ&lJ·ŒXJãçÂ^¶­œFn&BâKîeR6\"F×%ê¨ä)†¥èŞşcäIJT¯ş4à¨Ó1D’.SL#}ó!KîG€Üé„~4;îCVş)Ú:‘òa€„-…é\nÓ«LF{\0FÆÅÆÎÉ,YËNBp^^cÜ(\n5ã‚ÿ”GAlÖSàêclbäÒf@Í Üd_F£.KîÌ2ï¢´&zÇé¦O§=ì½U2BOtÈ2àŞa\0î6†¼3#BáÀŠ©QdLrL,PJÎ 	\0t	 š@¦\n`"; break;
		case "et": $compressed = "%ÌÂ˜(Œa4›\r\"ğØe9›&!¤Úi7D|<@va­bÆQ¬\\\n&˜Mg9’2 3B!G3©Ôäu9ˆ§2	…™apóIĞêd“‹CˆÈf4†ãÈ(–aš&£	Ò\r1L•jÀ‚:e2\rqƒ!”Ø?ÎF“<b&l&+u\nÓBQ(Ô‰DÔÈaÍ'8…k‹ÆÌ&ëm¤á†:¢’rÉ¼ê 4NÑ£q¾7s;BL¦x€€é¦:œ0çHÑĞÑ‹×^áòrœ“FsÇoM›úĞ‚¹Æa©™!¶jt‹ğ1;ìi‡Ö™õ\\“‘/éêMÆz´â%™mÖJÎ ªn5éNæá”är¹IÈ•Ûİb42\ríkJ: Š89@ƒ‚°9ë“(\$ƒ«èÉ=¨ax4@ˆÒ2²3iòdã£¬2¥l[hû\r#N'£hÄ¹¦kCÊØ¹#(ìë­Kr\$0µkÌPà,@P„»#+\$#ÖÈéÉÁH#Œ£xÚõ‹› ²’ÜL¬\"ÃxŞ×ÉB›ìÑÉJ»Ú®\rÈ°ÒBÂ:L\$Ä‰ ¢`Şº Œ€Ê	NKŠï­2ÚÜ¶ÏÒ0û3À£„#Æˆ%@ë6oëê(ĞÏSÜ*`@:Ã@ä2ŒÁèEƒ€æáxï_…È£¾ûËÎÃ|9Áp^'ağÚ¹#HÀÌ¹\rªèÒ7Áà^0‡É8¬‰¸¬œô¿Bs’¢ºÎn5¨É´æ&°Î²´¾!H\$º:Ş	ªæÂ¨î³4Š° P+	\"(¯+	Œ[¬µCU+É3‹Æ‚„«LL¢8ÈA“˜¬õ;«Ê¾^\n´µ-ÊÔ“<­}²®±ƒdš&Ğät• Â:æÈü#A‰lË#BW‚Y3N+¢Ø`P:%€S44`¨ÚÎÄ®Q]şÉ4(Ë5›NƒHÒ91¤‡£cHÖ5§X;n:@Ø67#<9Œl›(‰h î# İu¸±~Æ.h(æê8²b \rÌEé€ÓóË1ê¼»}]÷ÿ?4×uùÑO×8…c[Ô6F*º'° üj‹Eı\"‰H¢)(1ƒˆëScœ¬)¡³j´…(¬\"‰Â §+	#lŠB*WëÎ} @š§7»Ö\"LM÷~¦ÀVàÍIÛšóUã\r£Y¨Ã“èÉÓï¸Â<Û×N¬ˆC[™Ú+7ú‘\0 #€ı0æôFŸqr>®VÀ˜\$ûƒ(x6¹¥ÁÂNÃR!cfÉ(Î™ô’FƒxfÄ(ŒÁôşBÉ\0¤\r…p¼¦cšdÃËßƒÕM)ÀÌĞ/ƒŠ¹.ÃÂÈAôlxï³Ê\n2â90Ì’Bõ†C¨n#'\0œp¨ØIY0‚DáÂ‚\0‚£ˆÈrUÁnÂÚŸ‰ VjÕ[‡Er®Õê¿ë4,EŒ²p/@U­Å¤Ú<pŞ)Å¶·3÷5hH£ªä”A.¦±ï¼4ˆ V`e\$ä¤à)–³C‘Á³–€]U’´VÊá]+Å|°KîÈ‘äYëEê‡Ë¤)lÛòÒká»®H\$û-’2ËdjÌ‘í4†SDïË:Ù0(”®”x¼Öøc§ÑR·v>FƒöZáÉ-–Â¤p&õfCöğ\"¤TÆºt8ô¶³-¬´4’DBöJB0f„!ÀÈyŒJkE„äâ†\rY5ìr– …ChvRœ NÁI'€Qh2Î¨Ë4¨5F°Ë5ÒrnŸná¼;Êç²‰ƒYrVm(´9•Îa\"ùöZ¤åv ¥7¡¶Z¡¸Ë •Vƒ•!·a æ—D1;è!o®ÔŞòÂ¶J0 aL)i,„O¡H…jNe±'Lhi”d¨–30ØKáŒT-¯åÒVŒ¯B`ú3…fe\"<¡á\$‡“<¤K ¨&0ÊPCp¬ŞÇà6Æhû*ÑôtQ›cp‚a'\n<)…@Z¹¦a[5HªĞlµ’¯|äµ‹1'.~¹„‰³›ŸfˆØh\0´Æ0@èg,û}>†Æ€;ó¬XC8 \nn\0˜¢?CA\0F\n”¥s@§¬×f™0µ„K´–HRi §B¦‚‰æPƒ:¡å+áHÖx	á8P T­K\n@Š.IlÏ§.HaQIt…âdæsp «Œ’”pÑÜ;Ê?¶`ÎÌNµ\"q­´ü~¹[¸aÈ„=ì†U²9yBIêrÔäöV	:yÊñºHŸZ.dš2<ô•qBt\\æ7†Ïƒ+9´øÁŒ›V/\"†Î¼Îxu+…Œ)²âŒÆ	Êlikp\"\\…2¤ô¥iÌæ¡IÙ”2h¢”} AB«Ã³›ÒEğ^KÙnH¦(=(8õ¢u!ó©4X¸c“ó2Ò`ºÁÀßœÁTáÑ®Vüªë]xa°sæã†JZMHeé-r6B^HnkÍª_¤´¶‰mE%ÏbØ×@Aní¸¬ô1RPÃ\0Ê8âéàBÈ@PCkŒ•ïfWkVó\riĞäœ”ˆÜf,æ°90ÆF÷è¤ßé@* ’Â8E\nOSi\"ÃhÆƒÎü„²o´™ƒVS Ëar:šŸš8-Ec CL2C	\0‚Ô—3[	í”&ŠY®Ôg)™ãåDAGèèbğ/´´—<£Ïú\ré\$4Ò.5\\I!²”tàë¤ KßÉ<Ë”tJIØğppŠyİf×Y©²™™n×‘òòü\$¿¸®Ë\"U»î°NHür\nO×ÎB\"\$LŠµ£Bfò£'hˆ X¿üjË®¸·fJ2“b* ÈÆzvˆ<\0¤\r=ÉÉ\$é7Œ›ÇÕNäãzÚ)šhV„Ñïğ‘B	\\ÖÕ:SBäwS\$-¹9êìÇúœ[ÏäŸLÑlUæ¾‰‹¥Y³±(\"};o{0,;¿—¥ñ—a<Ú&sjñ™ÜÑi’¥âÁoæ-ß£/ş*\0ÑÊ ÙìZN@ÍøL¤Î.M˜ùƒ¢†A–gƒğ@.êd&¨›l^I00ĞfšÅ(°=\0lNãã¸ÏälÛ\$†(¢4º/äüúh\"júÎÿDR5ÆNe-ÄâäTÇ`€I0\r­l•†Şn \0Šf\"©ÖäÌ¶ÿôıM^óÌ´ÍÂÊşpb@‚FE Î®æ0¦sœíÈƒ\0²uPtNwk\0³ ‹/¤ûlút%ı/ÄÌOØ0ã\r\"m†‚ÿê/ÎtPøş£ÿÂğ#väÎ1Š/l,F\n(0®êî³îº,N¾'CIjİÌ!p­	îŞıpºŠQ:¯@İêÑ}ïîïñ9Âç°üı ˜¹£h¤x%„04cì(éº›âşE)JE‰Ä8ä´ÅEÛLÚ+Áx!©XUÑx‘|;¯îo	â/bÌ˜ã¬ëH;¸ÛèÂbËÒ5\"Äë‘Y#5bY¢æ[1MÍà1D0¬\"ù,zqâ>dƒÈ\\fJa@S¯ì-±`ñ‚4`æaq[ÑJÙ‘ÿ!R„Íè\\å-!!gy\$ôåQCRóÇ‡”TqY\$/Åk0ïòK\$ò)’ ’<9ÒPsDŠ{ÌØrjåGšyç¢JÍÄ<Ãáj#	(ÆâC)®f£9EÛ'ª¨nâ ÎwP÷%P ÌnÿGs±g%0aQ] ÏÛ,r¸C2*ı­º&“&˜Ï0§2³,GºÍnT‡ãá.…¸å	:£Œã+D”/Hê±wÒ<w§?-°Ç\"Ó2rËRÉF^£®İhlÏfÓ3\n/Ë4“)£	.3eö4ÓZe-ä¦¤øéŞC…#iâ0“fŞƒ@,¢ù7öªSxßS~'3‚¶Mîâì²fÅ ¬shß‘¾áFBIó)\$r¾á-ş„Ïã²X6oÚÓ*9;S«&3-..Õ:s¶Í²s/“Ç=SÊáî\"âdğH2_#â\nMÎZ:Ó¯2ÿ?‚´8òÈï35´å”?Ó2ÿÏÈı ßÃn¢`P	°k\0ÈJÒÕ0ÇRr¬šÉîŸ0¥™±³ª_C \\,hÒ£-DL¸3 s)D¯<	oş\rÆU®Àõãø%+DÆ bBÄì¥:p Toì:nŒ †K Ø`Ö\$§XGÂÜ'Ëİ&Ä/Š°Â ¨ÀZ&‚*<bN˜¤(¢cÎœØOÜÔF„!H®ÍÏ²ê¢P™ÀÒÎ2M@ß€ £Î]IC\"'-Pã:.:°LÔwå¦Ve#G­cLcÈ	€Êkà!ÃÉÉ¬P`¨]mDà\\h4WæòÔP_@ÏÅÀĞbRZı´V¢l\"´3RÇĞî‹ĞUoè-@Ş.-VLÍV•w4²¼ÿ#t5£B4sn>•~d\".ØõtıâÒ8æâæ¥5|ÇìÚuc¤˜©C‹!Ğ˜`©àÆ&ãÂXm°ŠÆcúë¢jÄà¥\r˜uâj@áZHù¥¸K¢:!GR\$†Nj¤ê\\ÓFBõ`İup8£höõ»\0ìzvƒÑWõö.\$Øí¨Po‚%I¾u*&+`ÂÂ\\/\0	\0t	 š@¦\n`"; break;
		case "fa": $compressed = "%ÌÂ˜)²‚l)Û\nöÂÄ@ØT6PğõD&Ú†,\"ËÚ0@Ù@Âc­”\$}\rl,Û\n©B¼\\\n	Nd(z¶	m*[\n¸l=NÙCMáK(”~B§‘¡%ò	2ID6šŠ¾MB†Âåâ\0Sm`Û,›k6ÚÑ¶µm­›kvÚá¶¹BhH²äA9Ä!°d+anÙ¾©¨ô<¦W-l'î0¥¬’;qVBê˜èõÒ§U«Ã!KÔ(ÎR…¥ÆœV\\eKxlv¡RºU¨Œäºâ´ÀBgÍ…vG›¨h)ºIô\rÈ«òrZÊŸ3–ËÛ¥v‚%qêu¢uMŞkEªp´ZNÆóµP‡éêQFÂæ)˜NÆ“qã6XH.++ÔıÅ°ÅR˜…9D8*ÃXÜ7ãp@2CŞ9%â Â:#Â9Œ¡\0È7Œ£˜Aˆ ê8œJ8Cc˜ï	ŒŠY¿@a:œµÈ±d—ÉK& À­ÓšŸ6eSx‹	3r…Éjb9©j:’¬³bİ¥ES¤…=ÌÒ¸ÈÌÚPW=Âˆ¾¿Ë‹8Z%o\nS´Í‹ÂF1í\" œºè“f†nºR”K,T†®…Š §ä*î3kÒ8FSÁï¢oj!B ÑëDŒ.T¬½³Ô\"«P–2º°Á P‚2\r¯¤!DIEP@0ŒcB9¾ƒ=oBğÌ7ãHè4\rã¬J0„`çF`@Yƒ@ä2ŒÁèD4ƒ à9‡Ax^;ÜpÃVUĞ¤&3…ã(ÜÙÖ€ä2ád\r°œ:úĞ˜Û#xÜã}-È²:\$«ç4%¢•!MìÂ½Înn\"ä2DBHûºi•ˆ4m)°Q%©=í^\nãä7W¨(J2=TæùÎSAÀXóş¹ª+„Ú¨­MZÅ©ãÇ‰7ŠğÍ¯ˆ;icjc8[iŠŒŞásé…½³`¾èÌŒ²Ø3\nX¯ŒàÜ³’4’¼6ª39l{r›9J®cÉ+s?ïk¾B%QU\0sÃ©ñxç¦ô\n¢‡\nbˆ˜¸¢ªğÉq.ËGRÀØËC¬ÓQ»½O\"Øs?Ó¸z†)#âô3‡¹!xš-‹#t*•£qâ›N'ı„	?Q-ôt‹qõåIÍë‹@°ˆLÕŒÓè—µ±«*·Fåq(VÖŞ´*“”wŠ¶YË€Pˆ!x]Ç‚¹kØR &A\0ÚCš%Z‹İk‡@êÌÕºfAÈ0‡–Á‰|`ø!° ÌC<°<\$ğ@}z\r!Í†Ä:ÿPš\rĞ–¢(RÿC(x‹¹^0\$ Aœa£P/T9@ØmÒYD€’Ó`Ë¡4‡D¸¾ƒ,©’o5ÆÍD™1AÈ£GDÔ›‘æzd„#E–©Â›Q™\nbL<¦¡b‰M*ñUEqY)»GcaÀ\rˆ¼Î#bŒ‚½×ØĞE£X†Idv&Ô©ˆ;)!í€¬ŠÂ›\$#.%áP4ˆ—èr^‚V«CrZAÈ«Ö  ZËam-Å¼¸äë™tJ•Ô—bîè~‡F»Á>˜Œ\0úÁÂ–PSbYxÇŒÿ#c~S…2¨Ì¿”sÒ]\"S¨5ê5÷‡fgT!}f0Ê3”hs\$Äd|Ä¬õJTX“ıHrÆY­•¶·Vúá\\k•sÊ„ —Zí]ğÆ†èk2¸ÙÎ4É)WnX„dQo†2&„`Ò§‰xÃ8™D“±,4n„ #’†Uæ‰+gĞèße,OÉ,f&æÚN!Õq1˜ X¡°6\0Ä‡C‚”!´2³€Â¡œ¢aÕ\\«°Ìj(l\rá,U:„•05¯+ÃtÆ!²Ò„úĞìT7'¹»1Ü™:;Ì®——\"BQnA@\$Œ›)Qı¥´’x‘0PLL*&^¸È¡dB{%ğT7JÇ1­`\rë49“ç	ƒ=MY¨©B4FÖ]DA•5-©jêpñA‘MDW7ˆEEŒ›\rA}¢%˜Ñbºƒè:°Ü°à²–j-EëÎ¡€ÒÃCşƒr£!ÛšÃ\0¶l)… hƒZîvúºÆyæ–¦ùQœ1•“\\ä¤l}åàFtŒ—]‰F)4V9—y:Ó´J.ÉØ—ù¸gÑ¡H•ıÚÍúï&€PI aåd¡é]kÑ*\rÌácÚå®Cª!D¡™	ÙM/U}aAÁ­!ÊÁu‘,µ'H›6V÷Tªb“µG&b0–'¤\\ÇÇ¥Ø”W(aZ‚IÇqÆÈò—ˆvHF¬ÇFDR.i¸VŠÈÓpš¢9h/ã)¥\"œI\\èLÉD•á(¶_iNá*XcúEÈcNÏ)–¾ÏtrJ§¹=|Õ‘ÆÜ0¤‰kŞ4RL¼Ûµ ñ\r`¨Œ@('„à@B€D!P\"éÍ<(Lº‘½¨—|Ğ[ÕrQT¡F¼ÔŒî‹û…@ZŠ>—¢OÉ‰|‡±.§Sü›HE8\"‘’–F–»²Ë;nµ:ç~Ö´¯'&<³·o[E¿!¥/j<‹¤ØldÛcY­×ÒDÓÛr& gw€vÖ^uûvŠÃ…LšÓ'8É}ÃtvûH=¬üÙ’¡\\Q_è:ƒÍÃ“ÁDé%û8ôH×( fº•âÒ(¨Ÿî%Ç³ıI	Õ#i6ûÎ^’dø¾GÂ,JˆöØûÁ…É}ûÍÈA07®{T`u«”8:Ìa¢ÈÕà\rem”tÏ‘e8í¦†Z¡úÙäæè\$†ë‡iC¤ Å¯¯k²ğŸ^«ªÌ†‰=öşdwÊ	.xåt.äÓÚeNUäÊ;×ôjxC¸aŒ5P†µĞº»—Æ6e¹•~o…Vky\n¡»/gXÖ¨1”\0İsø·ßŠ¢&½-,È:	¦Ş½±– J6£nª\nP „01B\r(…[­|@­L=¶´ÖânC“ÁQÙåş3€^W\"ù«!¬ò@}¥\rôFÇÓQæìÈçi1=~Îx¿ÜĞQ³jt“çüyt¯Ên’±˜OeäÛ3ßÀüJ\\eÌì9®jpb’C5‡P{Lşn2:*ÍÆ>ì®XhBt6S‚4LJHàçN¦ÃÜÙNn„\0mSú@d¦œ|Ñ'u\0§WhŒ~& æDQÉìNm(ù¢ÂüÑ¦Ÿ¥;ÇrLe2'RıÇH3ÃÄk!R‚âeFeH¸è.|6Î\n£\0=c8ÈbN±ƒ:ŸP¨M¬~’°²:C’9p¯/Î2:)îş‹PâìbŞïlÁ‰.FW\r­t;â¢Íe;í’e­ãˆà&¸„\$ğ47¤ØÌZ!ìÖ5q&Á\$ö\$nâÜÙ†«é2/hŒHìMã‚v†İ¤€ëFŠ8®ÚîŞU@Øä&XÀĞ\r ‚®’\r®˜p†>ÖQz`@ÈXÉ	%6ßmÒR­×\rm[­òÜÇ”¢±0ıB|mÈxñ˜Èdö¯\r1§­ëf40øê‡ˆ·Ÿ*J~Ëp<gÛŞê­œğf8‘Ü¢„!ãø|‡¶ä°èØ'~lk\"bû¯ÔJ‘Ö'iüàzM”à&+ ĞÇ!Ó’bëû\r eÍ(Q­-\ríÙ2>ğÉ(ñ+É\$ÁRğ§İ%\"¤¥ÇØÀ1İÃr\"£4=ø}Ç4.qT?­ş¥N|ÓN¸0ºÏãqå#%ès%\r*N±ƒ\nï¦Í@ğ/6t^GîÀd‘%‘[K,Ì‘Û,ÎÂjå&Ğï-¯l\0TCrÒ\reÍñ,í/¹&Òá#;±Ñ/&ö‘ç.’ô@¦àÄuGÖ0¢J­ìDğ²ìŞ&¤pàCpò½òÚ.ı G\r/‘Ñí“œ³5Qôbîõ	ÑX‹NT3‹€ÖG™&°÷6†ËO\r7%7ì¸\nt;Ä€ˆîI8'¯\$‘é9ó…6µ9ó	QÅ6F zó&Ó¸hƒÛ:Ó<5ñ¡:é.†<ÓÉ¯\ridCkº½@Éê’F3Üò“à“¤D¨ëÔ­j¢ùo?Sã?® Æo †sğ Øª*Ë=ï,óóÅï<ßQï	óV*ŒÑ¿13³CfÏ(Í;³DCN?d–oS0æ¦++Bc;E³uBón3’‰”eS§s)LêLdÚŞÍ¥TTKŒğndfC¸|fôg®\n„÷#c&ŒrKCKù+m¤!ír'¥%!\"¹4§±Iîeè¿ğ¬à¢#°øûˆ„e1¤/²9!éĞ¸;P½gfÊÆ®³àä\r€VÆ‹¯>ğÃ´pêlîƒ˜t\$œ\n ¨ÀZ	Ü,Ì1#1îÿ×MR©É<ñHÔzˆ’†*§\rd%³mîÄ}\"*/ã¶î3µì8ÂsÑòjèÒsÑHJ¬®x°J@BÕNp6Ğ0\$7bş*n¦B b'ˆwL¸æĞHœ%8ĞEzÂ˜¤üD[\$õ2‚®L'ÙGàÒP¼Ò%*2¨HNvjĞIÑ\\I]ğã²İÕİ]Á_uÛ^ò†ç#ŒŒ•Ù^Ğç]ãœ;’åÇ²NXmc.G5éZuHj±S„9Œ€.-s44Ç±š7mx7ï©S0ne5V±Ş£@\"V\n¢ÄtN´é.Xƒ(sş¤böüÂÉÂto'ÊHµå4zFğ—e:ß„\n=/>İöŠ~5ò¾öƒ	 ŞÄ îĞ´PMgÉ3k§ñ!‹ìÚÈš4\0"; break;
		case "fi": $compressed = "%ÌÂ˜(¨i2™\rç3¡¼Â 2šDcy¤É6bçHyÀÂl;M†“lˆØeŠgS©ÈÒn‚GägC¡Ô@t„B¡†ó\\ğŞ 7Ì§2¦	…ÃañR,#!˜Ğj6 ¢[\rHyšWUéĞòy8N€¢|œé=‰˜NFÓü5NS•z^e7ˆ±(áÔØu5e\$Ó¬ğÖa0‚‰†“z½‚‰K¤65\$¤§/ÃFb#|€i5™N³Híøíj:e”“zöÇg…Ãâ Ó,»\"TŞ·ÂOÃo‡›q¦¼y„Û”nÍ’~?‹#Ê©+ĞMQË vßğMÆXá‡PŠÃ2\$¸D¹^°eÊ‡SqĞËt†Ì5ç#D¢„!¬{ê¥°ƒ¨Ê˜£#›ÌÈ%*ê¾Û8ƒz8—„\nZŒŒ#Sz:c› İ(éÒ &\r+î0pRR'©(å	Bƒ\\øn0@0µˆš¾9ƒHÔ Æ^Ù%Ï+G‰è#Œ£zJ:%Ìˆ”¯PÒ‘\r¬¸ ¤),\r³87\$ƒJTÅ[şò'3¢öJ£ê2 P¯0@8#˜òícLâÕ¾ƒ+\0Èˆ##ñMoOm”üí§dò¦HØº&TŒ!`@Çƒš~MHÛE„â4C(Ì„CBh8aĞ^õè\\Qkà\\7C8^ÀèôR;Øƒ ^(aól¯\r°xŒ!òR+#ëPç£lˆœøBóRá SÕ¡íÄóu%ˆà@7+ÃXó,»E *°òo\0@ÀU¹­På¾µ„£\"n0Ã¨„áxk\")®CRƒ,ã‚Ò®IÉ+êµBW'2	¢ş˜;¢Ø·_«’)[µ-Ò#>ƒZq#8ÏXŒù(ÓN÷KÔP(û¢&C-‚Et£ì\0Êğ!“0¥·ã,:œ&Jk~ È®<´Œ—H–Ÿal3è\rŠòÒ5¾úT(‰j{!«»ÀÈ£›{^7l6À{åÙQ»ìƒ\$Æğ˜c¿Òø·\n¶5\rVÂµŠMXÒ—ä¬ÑN@à#Õ´Zã ÌnÜ+!p™Ä]È0–®qïgoJ@å!•hÃhÖ)¨ä˜OK“¼<ÚöÊSWZ\"‚3\r#:Z2ø¡ô+ÂŠRôCõÈa–Èc·ÛBjå¶Aí‰mîe„4á_¾‰zÜ;Èû\r‘…ª9eo\"€3ÒğÊIÂ	EEqA”æMŒ12N]=Ò‚¼ƒ(p+Å2Ãèj×’;%‘@¨2jsÓñ.,ÏxR*\"zjTÒ%„õ'¦ ¢×Š/&š'\\L˜i°<¥Á!I„5„Ê İ`42æ'Óm	‰á4Ğ¬2ÂÒ„Â¡ƒ–&ÎCeöıCœHNQ)#\"H*MCJ\rrä49ÂfÎùˆ¤€D¬\\W•-Nè+d­°tW\né^+å€_Ã’ÃX«7òo™¼KH2†€ÈvÈÈhGì˜h)!#Ñ%!&R~xqı>±\n@TäToF\0Å¢ƒìjM'¦\"b ½ÉkÈ¡GÈü¬Õª·W*í^‡u~¢¤DŠXË 2‡ƒìçYü’Z!Q	¢8ô^˜-Iá¼2%¾YZ±÷2Y'Äü—ª”r”†“U‰\ni<\nE|2¼Qšñ/DaÌÆÂ#Èdì3°Ô˜Ü‰h„g‹ªW(BèTSFŠ8Hg	«ìC´l‡ÅH¬JLh}Hlõ.¢Õ”yä¯d(€ …é]\"ƒKÈ0R£¥õ~ex×¢™ş‚Ê¶¡åÉ‘jEMI«~tÌ4!@à±	¡ª¤ÀˆÏäSP:&dÔÄ­µI4ëqŠ‹r„Œñg˜Ò2¤Å±ö„geK¹ˆCÑ4û«ÄŒ6'ñlÇë1üPÇM“‚\0†ÂF­@\"äz\0L+Çõ?RèjeŠs\$Ê7 Ó\0É¤õb6ØÀEğeÂT;aä™¿0ófZ(<É—ç¦JBQ¥-Í¢ÍÔ1H‹Ÿ_	î¹>hé4bTT6!«”vĞó\r%0æŒÂ\\€O\naP®b)é¼¤ŞµÂ»QÃ„vì‡ÛÒí‰èny9‚1õ*ˆˆ\\\nÄV9‘•ÂA.ô\nmÂ\0VòvL0T\n\0ê-Æ5äqjy;Šu¥5”¸H‰!\"#•˜¾2Tnx1	k'µØã³òØ\0U\n …@‹‹Á\0D¡0\"ãdÎ¹¨i0L‡=±T‘WšeF,®Á\$ƒfÍo’×gÔéÑî\\°²Òh ¯b–”t›\"£\$Dy8ÃÍ\$'ÅW:Mm³¾¿Ô¶hpêŸ7 4b‹Öû;EuÃSZÈ9v¨Ô‡\$<ÁÓî¦´İ>°İ”+³Ó5®ŠÒVöŸ)b,…{H”6 ”\$c˜±››¶ÌZÛJi…t­ÂfjÑ‰éhä9°° àaÃ9/ ¡Ì1«\0ÃB0·.)GÙ›%¬·‡GcD%æ½W¹—\\b‘{/\\aÀPI•%ño\0Ì‹Ãná\rÍ†‘–½\nCÉ~ì[æpÉY¶ÂÇ\$²éİùHÙ2w‘«Š%à(!ŸĞÆ‡x\"±8è1ğ`×ÃI2˜§~LGÄQÂ0;ˆşĞfƒÊ1O¡æ¯6‚^],`^H7€ ˆqÌ‹«'ôu1|jC	\rÉ'Û„»d©f3Š>’ óĞÊa5 ö\$şôE¿aj2úb\0¼;VfƒKêá¤×™p—Ñl,fˆ!¦(InÆ…zÙ¯%ğß¯ôğóØ ·dTa¿³wĞ:Çk3Íºó‹A!j~n(ß– ½»wpßÃöşlâq3Ôµ§&×—X¼÷¤ù`ãóJŒ*5#ÄƒVõº¶(eEø¢“ß¤ñ<«zBGé1A\"	\\š[v’C£K¸‡LÇYÜ6E6\0“Ï»ÿëıú©'¿1òNôÑ+ğ+ÈÛmà Ÿw·o?u¡o˜\0¶ã‰qBŸC°t<	¿2jö¯£cŒƒ„hé5ô¤ö×GærëJÿ¥ ‡Î¸ğFLïLÌ@Çle(ä'NCÎ0\0†¢DòŸ”ªP,Ûâl÷CB@ëæÌÈL”Ä\$!¢\\ÓfZB(-lÈ¯J.†.ÀÑâ\$·ªì--pn›,’È€ƒÄ`ÜMä®†÷P6¯Bj”mÖ‚Ôc&6 Øï¶\r\rÒyC\r§:F´%‚\n	Ì”yMÖ-I²ÿ§\0^OtÎOy	°Ğq©ğÈkl´&Â–pÌĞÒ°P1°İGn^,èv\r™\r™\0Dp¦Ñ‘†ï09	cV ,rÇ0Tq*‹®Êœ®ìbò´ r±\$\"BòT±8înêï,HàNG\n ÿìç§PÄ£Õ*—qopC\rË4ò¤l'­òAL€\"&Â,£PÂš4J2ÿ%*°¤\r(ñHXb£˜\"\$<B‚j\$äçà@Ş0 FËŞTD~Ù#ôn`<ÅD6ÂÀ,ñ¦7Q~EtKîèrp0^Øâ«±ÅÒÛmºß°•P; Í²ò³°İ!‹—ùlöÚí¹!£vt(?\rg@'D¢ğ5!Pú28tiñr,İæ%*/\"â9&~¦\n  ˜ø*d «‚1âT/Ë\n‰ñ4?B>„\04’°İ)1’M\"ÒœL’W\"£o­Ìf¦nĞ’°\r\0!+¼ÿe+(Õ²Ç+Â,ZLÄ¶#%!‘²%G6Øåı\rr!\"Ç4\rg8sÒ«C=.g:CÃ·!1#%²°[òõ.‘´_RÇ1öCÆ0-ÓÛ ©1BQ%ÂÍ2S&Râà Êàèû@Ä´€@„^cB%3E4€Ñ4ÓPhÂù5®áÓJF³N“ÏRá`È%0¨–à@á³FáèrâN5’™\"Óã1w\$³\n»g/9)\"’ı äâó¨ÏÒÇ;Sœ0 ‚G27\$R:=íB£ã·#ğeÈæ©ƒ³ÖA³ÚÔCgqNí!2È]K8N¼=¦ÒêM}+òø~¢÷	FëD÷@Ä<#uA@\\A§ê('ğäpGª2T\"=qúìæ!äŠ«Hí”?æDEü°d \r€V7ÅpŒkëƒ’^#Ê“©äMl\0,¥ÉÑÌ\n ¨²@pœC'HQó4ítë)\"lÌÒBj.\"fpC¢%j”Ê#”ÿÖ{cgKã˜2.äå;p—G-0ƒj;kì»qâäÌ§51â2B5#3æNÔ\$¦Nc‚áh8Ì}hˆ;%ª{‰ğ,Ïè]{ˆhŸÂÌmRM>÷O¦gæS‹.Ó—Sæ÷O‚'\n5\$í^FÉ èäNÀÂ\\æ]Ä>]@ß/åÎ`k,˜ °\ntkb\n[ŒØ_í\nP2ì°\"ƒ\"	àáTÂ*7eSV`‚7Î¡YæÆN/åQé€%G.Ì(=3Qğò<Õ¸Ë.¼ø58HÀ‚8“È|Z‚Nd\$ru¬Ì,ÊçC\$Ô\" "; break;
		case "fr": $compressed = "%ÌÂ˜(’m8Îg3IˆØeæ˜A¼ät2œ„ñ˜Òc4c\"àQ0Â :M&Èá´ÂxŠc†C)Î;ÆfÓS¤F %9¤„È„zA\"O“qĞäo:Œ0ã,X\nFC1 Ôl7AECÉÂj :%f“™†0u9˜h¨ÁÌZv¨MŒq™M0Peˆà¨±¤ÏL™ˆ'SÔİ”Õ\$„ÓyÓŒÁÇ6¤å™ÅãMÂ–tæu6JN’Bµä@n˜NÆSĞ€àa›CæÆJy¤é6„ÜÓ)Òa¨ª„j÷ÆÈTáòB)»?‡9ñî=S¸AÅÍôÚaÖ2 Îå­^0Ws½à¦g3Şs…>A*7{zÆ^Çˆ¦½£0Ì0¯kŠL7ï0*­CbØÌˆ£“>á)Ü7<ÊN17‚hˆ¼cs:³±è ê8!(»lÜ#k8Ú7·éôV…ª P¬2©ZÚ­+Xæó;,ã(ğŒ3cKÆ›(\nŠœ)ú`ìÆ¢pŞ6ŒLú\n\"-ÈƒÀ4Gø!	†W1è(„Ä\r2Ğ)4Ã(Â:B;;+³ªrD\ncË²a•\$øŒ¶k„­’íÊ'°ûoB;‘F‚±c¤Àò(Ët”üÓ4ÚÕN½mÌ9%Ìzš2±C Ú¦<ñ+O\"ÈÄf¶#Ç@&Ó˜ğC‘ûwRÅJÎ¶³naQñøX‰8ĞÏŒÁèD48Ã€æáxïo…Ã\r]X;¨°ÎŒ£p_fè°È„J\0|8\rƒ«v‰Ã2,—T¡à^0‡É ƒ'ÏJÂô»‚\$NìL`è¸UŒ£,Ì#CbNÈ¡àV,ËÊ2@;AR²¢2AR63¯øèÅ6hºÙåÈ(J2xÆŒ€Noœçn*\n!ãdCV,‹4Ç+åÉTÄ\$ÃJTåÁæ:Jôğã\nÉ”Ã£C#;­3ã:‡çtû¸ˆÏÓ%±C>¦3ÓÏ`¤2á£–ò6¤S[\rær±J@±:ß™Œ0\0˜Š7Õ`˜ñÁ:øÈ:¥20ÅmïÈ¦1ñ±–°´¢ÒPéU›¾¶a•U°¦(‰Œ\"£Â®7K®¶;Xó+aÖ'áŒ‚ãøÄZ‚\$hÃ1êo;ä\rTùäê‰<?ÓX2\$A„ø`P¡ÂÉ]\0003¦³z µM;1S­İ+Ú\na‘#µ\0Çæ¨2*‹ÂÆşÌˆ~j4È˜â¬Aé½ª‘ûheå\0á¯bz´W‘ŸbaÈÑºÂ„ƒy_Ì\0’A\0æš\"ù0ÌR\rƒàA\nd'd\"dZ™Œ*g.b†˜c´2sK¤†\$²†î)©.&µ{‡ZYÃA7&ÇÂÃ:…Œy0=P§‡e2Ÿ&Ñ>\$‡U.³É©m&Ğô ÜT\ršs\".5&3…^†À.1P7Åd?\"’É‹…B/òc!É5ñ¡99€É!<n<¥Õ9ƒ>^h %2†àÖM—Óÿ!ˆ ÆÚÖz!„Ğ-@´Ã*ÕZëem­Õ¾×Ÿ\$k™t.¦İWP\"ÒİôxJIœaSéH8&ÔF³Ô*:Œ…â\"µuDïÔ‚Œì9¤å”£H‚Í\"#LV¦w¥4¨•K`:-¥¸·—âòÌ9.uÒº<<SëÁyuèËWIP”’pÚbJ„7®Døn7“dŒª™òkÄÊ6°Ö›¢	0¡òc8ªÚ:.¦àx‰å¥µcê¯ 'u‡ğ´vvgZ±³h´›OñTq\rÚÅ`äB<)ó©<RM)…:4:ƒc4'u¬ ‚&V„]K‚\0PP	°)FX9ÜCN™%\$ôö+ãl­Nà|B¤Ãšc^	ÊRjÅ¤ÂŸ\$j¨gË t\n••ø±‰ Ie!å«ƒFMM¹{k\$–¬µnùß)­L5°ÓYË… 7ÖJ#RÇLè²5\n¼5®@Â˜RÅ,7\$Mò7G\$²2P’ñØÉE_f¡§#R‰ ÒÁŸ8d¼ŠPÛÓ)'gdˆ™Õšgm¶”L:†v\\yÒj|²ó0›e+’é¶ôÀç«c>êâ9>ä›IéÖ–y2‰Dv†ÆKË6Cä…”è›\0Â¡(Š ¹8Ú”w“€©rè<Úºbûm	õ9{…œ¨W;­>c#¦µÎXŸ›¹gÏA4‚¾!ú\ra®8&Í/@Ş¸q£nD(›”sÎëÂc`*UÁÊ¶H-ùZrizËcÇGáÉBÔÆËL[%9Æ†u\0›ªli2àÂp \n¡@\"¨rşa&\\Î’µÇzõ¢´|à•È‹˜6ô‚ŠƒI\\¡æPÁ<8*U0s%¹6ÇÙ2”ÀEJô@‡˜›’ ™[.ÒH‘“§°P\n@ªEß¬L&MŠe®\r6À’–w²°ŞÛÂÂ…5•J`¬Ï©Ró³·…JÚçë¾²/ş<ÄFÿÑ+ÙR›Ç¥L#¢ÙÔa^ÈÚ†—PAB™ªl¨Ü9TÔeÔ2|\$ Ãº‚hñ<*¨êj¼‘êai‰N´}€ƒp”ßA)g(åÅ¨†õ—¤ù,{_Ì¤ÆLŒhl}P)µ\"0PÁJ|Dúäâ l^MÂôº§Æ5 Ë\"K/sğ—ZÍU«±æ¸zØÏmd]‘²\n\n•¨&\nŒC1O\r¦hš‡tÅÒ)œõ>Òö˜ëwl`Åhıa©æPÖ´euX™Ä—y‰É[0ĞÆô|O!íE0\rùñÍq=†¨njF\\‹8Aä’’%MC\\o\njÕ=¶ÕP[´~Å»Ã…[KyquQz#ŞĞ¨C	¼ˆ3ÆOk–¸Vºìö¡'-‡É=çñmŸ‚ğ@™úæ=Ÿ3Tú|]+KÔ‰ÄÒEL[Â&WJñgú˜˜D@DqËØŞ”HùdÛ¦^é]Š€çï}w¿¦½,4ùÃBÈmU(~A|k¿‰#?ô^É)|ŠKwé™§÷:9~ Ëz¯åûõWô|ÅyOşA™qê¿§Ño^|©ìÈ­Æ¢rß†¢3å&» ˜\"gî5I†Câ\0¨üQ¨\\m'ä°\r¬ÒÊ>É Ä »vs–É @\nàÊCÚöƒÿ¤ÆÂâ\$\$öB’4g@^â2Bbâ2‹&<ä~5\0Êjª-\$Â  w\n}BÒbâ´bÒYN€ÿJTeiğÖ‚NO-nâg\nŸáR(p¦Ê«\nì¦¦‚d \$°¿\n è mj¦â3©¾¬GN*‹R;ä@‡H°ÇğÊİĞ0\$Ğæ#ÄåƒÂjpöÎ\$dÁÊŒEïÚ‚ìÌtqÈäP´\"D0` ‚âÔ×ãè‚ç½Ã|‹LîÎGJ\$ì÷å?PŠç„\nÌÊ\"Hi\$<_ˆ Øã\nSNvh…ê\r£6FŒA\r.,âij£Ù”ØOÑ×·qœÔ­bşÛêi‘¬Cq°x1µÑ3±¾ØGµG‡PÈú‘¬ò§¨ä±\$Q°ºÕ§ yQÙæ¥Ñî·àç\"OqÑî\$Peôô'ÎVöşPZ˜é#oQ* ‚G¤K ’ öÀÊú(õd] ÂjCCÂêDòêŒ¬…#ÉRÔQÎËja%lªêÒ/«jÇ%L§%’q#Ñú1Ş/LêBêv ŒKÉ°Â'Ğ—@†Éò³«„rã†uƒˆ%Ë\$\"–e%*³k6G\0n‡#N·2¤ÒR‚x1\nø<\n-BÎj`ÍÚª²¾6mh‹\$¨ÉÀ‡'Ì¨ê²\\iPdbØDn~šší\r§’1ğäd‰·r-'k|\$ó%!òcRxdnU(QXÓ3Ç%\ngäé*r=uóP~pƒ5“)'PÏc;53W\nÓ)(pÎx¦B4ss6L½4nÓ8sU6d\0Ò\\óĞš¡¥ÈLdË	HC£Îkl¥¢ÊYR6}'“]“.4’#³k\$ÒQ;ò4üF³€w¥ôj%K1'ŒtÃêgCÒb4 #¦İ>³4³òWl?‘lFH\$9°ä>GØj3Ãê¤â‘ÏAÃÍB7Ó;BÇÛB16Ğ1>&2aã;Aî@sÿC”!\0é+r<sn2]=Ò‰ôDxôZiTPyôrêäÀëéNE€ÄãêŠ¢Ì‚Hë€L¢mHkL&Mü´‘:N³H4›H‘ë”¤`CR<î¼ì~q¶}®Ê#S[0¸šÔÄí”Ë'2\rMNÅL†¿F“~úÓMtäPÀ‚éÔïN.ÈL\"Ç%´.Gã8dzååLÓ)3t\rÕQ/MÏ…6\"ñç7³B\$€@ˆ|Ò8U€ê†^nâğ´¯Pã#ìÚE{2ˆ.4§ZºZÚÜ4âlòõ]ucŒ<c2gèÔkRáPeV\rıU&Ui”@ı¦plğÕVíiY’…dÆ)ÀØl¶\r'Ø6²Ï?ì68CƒDs*\$mZ“BÛ²£/Bz¥k„}£*­ËL\n ¨ÀZÂú2I!ìˆª‹VoÿZUÛBUúù5­\0\"é\$d>NhõÈ€3ì#épMæP—'C2A„|Ã'JîÀ@ö0@N³5d#Â£b!\\2üL©Ú>…êÖähvX|Œ½§Èpâ2«î¬MãL5T²BÔÿBÎ€62Šˆ\rÇVxdœ&Öˆg5§BGÓo8(–˜Úö`q<I‹jv‡jÕq•k–ª*–ŠV=ˆê-E^®Õ¬ævÈ;â{2B\nnæòo+ÒÖÆ7Gu''Ì8ÂMd ¶úr£„zñpHÃÚ«­&µ•.3®ë\$‚\n\nÍVU	mDˆpá1@‚\rÂdOÃ2Á,ö3(éiÌ.-4cM8Ò³şjë…íMp.ÂÒ7PˆêpÈ¤–@\"Ëz.A\0ğ¤^jªNq\"ØoƒÆ"; break;
		case "gl": $compressed = "%ÌÂ˜(œo7j‘ÀŞs4˜†Q¤Û9'!¼@f4˜ÍSIÈŞ.Ä£i…†±XjÄZ<dŠH\$RI44Êr6šN†“\$z œ§2¢U:‘ÉcÆè@€Ë59²\0(`1ÆƒQ°Üp9\r0ã Ë 7Q!ğÓy²<u9cf“x(‹Y™Á¦s¬˜~\n7œ3Sq„Ù2›°†ãA†W31Ì2‚)’…MÇ9ü—!’a®¡'#-äÙ¢Ê ğšÕ´áŠ;bs[™Â7–0˜Î—£a¤õ«VrÇLÆjPG™4—J9¤Áa\$µlôhİEï]^DPÓ£Òõğg_=kÃÑ0÷ï¤,IË@Lóá ¢©Ï@*ÃZ¨;¡)úL9% ÂC°¢µ¡¨: ƒ¨àŒBğæ9ìHÈ”\nJ>0ÑğŠ¬£,é-ªº´Ñ&fÑ©Cšœ¤*Šz<2Ê¸Ò¬«h3R6§èx#J°@41/Ø†0§Ø„ó¯kè¤2§\0P°2ò è9ekö)ÇêÒZ\niûr¢Oâó*B/ÁÒ£!AÈ¢’é’4ä7®@('ém\0001§á\0Æ„P-‚ú ŒŠ\r\0Bl'\nÂìL(àÑÛòEpXÃ»º…&´ÚCğXŒ°ĞÖÁèD4ƒ à9‡Ax^;Øt¡I'ás3…ìˆ_\rU®¨^)ağÚÄ¼ÃpÌÄ¥ªã|”M(˜Æ1¯Œm)ÈÂ\r¦ÿ#l¾:¸L+ö&ìòtä9…3yŞ£Mî7.R7Äª²'\"\rÓè+£k‹\$‚„£ @1*Ğˆâx«[8®£¨ÚÆ­+Zû9aÓ¾´CY’£Ã\rS.¦j\nÌtDŒ-Ã5¾Ü4\rÈ„44SrFM Œí`Ï(HÂğ1´B’ÒG‰KªÈ´	ÀçD;ì‹Ü&L*¾„&®\$¢¥quqÆ1šı­¾2å.œú¤9nl.¾;@¦(‰€UFÅMº[É6Ş—²BäO|õt ¼MıÅİ£˜â:Œ³8†Ö<¼·13¯ü¿3¢•\$õÇÏ¨( Ü7QôŒ)U2¢4Œ|ÀİrAËğí¯HÂJ/M4(ñ4ØË|oR8…·ôS;Iqgù–\r«Ä)XÚ-c†9!/@9>ÃÍ¹o%ÀæOéÖ|aôjŠ¡*\\ÔhŸßk’)éÄ^œ\\dHFÀ(ü¢\nkÓi³m%µE¨jÑQ2§¨ˆ4TèÈƒL-§µŞÒ“QóEUğq„†nE\n£2%)‰)&^€HDƒ¦\r?^êKssÍ´7B6×¡49…\$z±ˆ\\ê`‰\"\rèP(*ŒáÑ\n-”“–“*€Kj×#…áO©ˆ•|\r\"à+–­²¸WJñ_,\0î°”‰çX«d†à^QLjÚÀˆG„~_i(Iá‘xD¸ši\"|=.„p3\"DD§Ã¤BL*’¨\r„4Å;rÖc”RP¡Ô+eº¹Wjõ_¬‡DtYOı…´]óus1ö‘×¨BÓëhzføû\"5]‰ñ@n0ü”Û\"!ä¡Š®ãeCº3è°”BF¨å\n˜6I¹©2bÒDbA„3£®¼èsÁÖM—`Îyç§%s|ÿ\$Ek	Ã	†²À¤^UƒÂ/‘\$ü¢“*Şm	€D\0 oxˆ°‚–\nNJù)ü‡ò\"DäPåÉ²<mÃI¹\"a,H°éÔ°oSs”7‡t± ¨‘wş—ƒÆ_\n°/Ò\\ûI“H8v&g¢À9¼OÏ1m2ÁÌß(‡á>Ö¨pU*­\r¡Ó«8ÃB9z¤3«†&E¤ßjn†ğ×\nÂS\nAøU!CU	8 ¡º©\n×O\$Ø)sO–(N™è•LàxQxéKàÜÒ,¿&„Úµ~m”)B.HÚŠ¢)‰Hã.d¯î¦™&l\$4'h´åæes]—ÑzXfÑIñ\"G¶Ô83fÒ;¢¡<)…BÜK`Ëhi-ôÖÊT¯!9ƒ×*CZ¦¼EY%Q´ÆI@×Ô¼š\$P~@)µ¤+6bÙ	*ğ7ğ™n™´\$´—‘ë\ne‚0T£™ß‘–mnJI4É5˜™e]İÆ4‚‡€Şá<¡>Ç\n¬ĞP¢ç,!\0¥£’ ‚Â U!0\$… ‚¨èO	À€*…\0ˆB EÄ• ‚–/Æ8Ì\"P˜qÎ\$ óúÊâ<È2]‡\nl™¥âM!B©d'‡ÒÑ¬K3Ç¨íCğ½İ©|E~f•@ƒLY}§Iaì\\vçÕFÜŒæE93\$Ç¡P×M4›ÄHM•è.WaÎyN.pg}\"ä \"e’FÜ7©ÔŒÍLSõceıG3B\"Q¨:}ç,ûU!SvèE\n·&‹Q‚–Ç)[LnkOUkt®cpM¡cá–¡†çrÃåÔ6b İ‰£z ¡Rı’â`œLsµÙ©µ¶È-Ÿóªm	†hœ1&êg»Fkf²\0\$Àèóù–ª5L¹€­¦¢4¦8ã%÷½ØÑ_FhĞ™CKMÈù&\r (aˆÓ¾HXÛ’_ä(Vğõ:ÕŒXe‚ådó—Ş\$åñ’Jná;½bOÙ\0C\$aŒ5W¾”W+\ri’ôÙ¨ùc¤us›\nHÌQZbLSL´°õp‚…™g¸)ïÃ¤‚2Ø]%Ôé7GíGQáP*bpŠB\$nS¥0†)ù~|LËF)èF€Sà‹±.çÜX‘ Ù½ÕlŞ]\0»z=\nTïå^Æ;ÑÀgJéCşk’IWğ†À0ø~ònr ñ~R‚•S*uÛ}7¦ş„y26JÇn5şÓdÜø ­\\0õ>ÕÑ[æT[àÏ¾Ä¿x7jÉ´Ëb9\$‚Ë—#Íôà¬©ã‹×ñ°6_‡7Ì©M ç6)Åòˆ\$Öà“ƒ’mß\$©CœƒHå>H×ŞúoNÊ•ì7ë´„µ\0ç†P2]g 9£\"¬íb\n	ÊFCfdğ\"bJx#º_êÎLèã¨˜ˆ†w‚Pãå&—fŠ£DÁdÃ\rDú½mÁ°o.¹,‰pN2ğR¨¸‰P_cdK§ÅöE¦O¤Úf¢ìØ)8K\0ÊÌêª¤\$ÀàF£Êb2\$-#‚0şPšËâ\nÊ&ğ¢¢6¶è-Å¨  ‚5â~ĞH\"‚æL.,º¦B!ÈsÃ<Q\rŒ0è Ğádä\rŒ€ì²lÎ4Ê-p;¥Ê/Ğ*dbm Og %®*„‰‹Á‡Ñ\"‰§LÒíq±ÑPKC°ˆ‡<tq%B%°*_¢uq@y«åMªM±\\Zh˜0 äv#òÎúñLúñ 1'‘lò¨Y*´ómü€q;nÚÂ(ç¹QP\$1”æ\$Iª%ñG®KÌ&¹	œnpìcï2Á#ğd”kJX„é¨!,)b5¥¦%fDUâpœä|ã‹ââÎBOpc±ÄÑĞã¤”±K”VŠ°“Èk©ª+†AãOà_%öÒ%Üã­°\r©²x.rä‘üd1¦#C91§\$qZ5’NÓP`9Q\rĞÈ*ÇwqNqP/òi­Rw&ÌÏ-°RjaN^#€‹(¦P.&~êÎÛ\"<Qb.nÃPÉİ&%'Í8²pDŠ°¾Ò¸\$Ò¼e‘³&r»RÍ(2p9„“È-Ã‘-\"pe¬øf†‡’ï\nÉ-Gy\r,2ÆlR€ÊD£_ÒccHvª„†’Îï	1±¡-³22&ç'(svÇq/c1’ ±“†!Ó#ÓJŠ²ä#“S3ÓZåE\rd–ó)¨…`É	’Cò63fĞÀÊ…cÙ3u6Y7ªŞ…o˜ßSu,%'nY+PM&c<çƒìM“101:iˆi’xÒ};N{!ÓV\0ˆæ³ªçÒ<“Í;‚Òs\"wRÿ4rt¨Ë!-“3'ÓèdóNò/‚P	\$`ÈG`¥†övğ„M¤®D­ï	8Ó£Z± Şôp(cbï’Òşè²1\"«B«FBì\\Ô…dú#C†R²cBe5bNï”Vƒ´Zñ‘\"N\$¾\r€VcŠj2CX—ÓåV˜¤°3âìFï¨'ªtJB9-¦Ğ¬h\n€Œ põ.Ù¢*À¯¶ï‰Kj6AĞjŠBè\"ô0MhS	5tÑƒ‚<âH¯€?±8®Œ¸“H¯¥;g©(G:+@AH,Û\0äpË4¨\$IõôKØ¸Ä¨át5âmMï ×R¨—F\0âyMó2(3HÍĞpN-µCLF8b5L¼PÚRK&5=TôÙULº(b‚èõ]mVèU\$[Pm4 ¦œØQ E£hÚRƒŒ°\rÆÊËlğÓ\rÇZ´Ob)\r mã|Bn¤€Ş¤Çõ)ÎüU9\$ÛW-\08ñ`n‚LA¤Ú)4ß´³¶MµÎ>Ç`…2È–N‘ZnªÍUhhMµø@îè.4/;ãö æÒwçá\r¦˜B¨\rÀ"; break;
		case "he": $compressed = "%ÌÂ˜)®”k¨šéÆºA®ªAÚêvºU®‘k©b*ºm®©…ÁàÉ(«]'ˆ§¢mu]2×•C!É˜Œ2\n™AÇB)Ì…„E\"ÑˆÔ6\\×%b1I|½:\n†Ìh5\rÇ˜4¶-\$šL#ğû‚@£'b0åT#LIRãø4ª„×TK Ó6º~#qŒNbÊ¨4*óMZ#ÑÅ\rî~±Å°ğüt¿!MDa‹Ì‚ƒÍX­·ÉV‚C\n“Ç²	\nR\"–ŠÁ¤[ÆÊÅ’ˆÅ¡©gOx’âl{EFæ%¼kï¦ÑÚE‘±*.­t¼Ol¤‘D¤İà(ªn5›çsp€Êr9ÎBàQÂt0˜Œ'3(€Èo2œÄ#¤ê8Sú8>c˜îõb/¢‰\\í,âŞ£:¤šR‰-¨²Zì)Éâ\n•¨hÊ–£¬ë6àD­Pä¸ÉJ:n«&Ø0h20—£ˆròL Ìë(k¬\n2,•.1Û²•0Îc±¯2Z@µ,°Š>®¹Ëa\$ÈÚÈ‹#‘*¶º¨Ã'%Ëî¤â¤%2Ä—Ã, ‚2\r£HÜó¾ÏÃôş?Ğ#ÆüsÏ>>Ï{âù¾£¸Ò:\rxêşŒ!9ÀĞ@X”ˆĞ9£0z\r è8aĞ^õH\\0Î“Î=C8^2Á}'JC ^'¡ğÚõ>³Ìõ\r¯xÒ7Áà^0‡ĞR1KSlºk©è’ò‡AéR0Jé¸¿Ái³mo¬“R¾ì»10ˆÂ²˜®0Cu‚„£\$&¶Ä¨Sh“Êêô€´I2º’\$é²Ö’®2®¸ÍŒ+€ßLJ<›İ¤äm3:F»±.%sR_šóTnàJî«°Tâèñ9®öªT¦¯²¢O4!Û’´\$ŒÉEˆ’âŠ%¤Âì!H²%²2)µ˜2ÄœÛª2^†-¨€¦(‰šÈK¶Î%Æ·K³›i(ö­½°%¨òU+ÜËÂ#´ÊÒ¦Ô‡ÂénÄl‘-Ò£¢È¶§ o‘û'†9ºBLàdã&…D©z0H É|ÕÈd),Ñ¦¤B\"~–9›^/Iè@6£›ûL×´àè:Ş3ãËxCóeYgP9‡Â3\r#?X2öô<NPóØ\"\r#›â6>½Ôó\rŞ_šıyıÊ<•¥dpT|—¶Œ ä:\r‹Dq¦YbJ‹ëBÛ¼:Ü\nÛ4eü:ÂÆp*NèæZilGñ hê\\£#”´ÿˆ‹EK+Ôˆ’rî™Âfb&˜„&¢KÎªWM«ğˆ âÆwùoª±8§0äÁà1c.ì­L‚6§Tú¡Tj•SªîªÕl&VÉY+@^}ŞˆtXêÔâBüÉ(x\$¶¥`JŒ›cD\$ÖÀB\nS*amÇ@H¥B^KIQ8å Å³°I\rt-…êyP*%H©•Bª„Š¸õ«f­^»Ù\rÏn\"+Ø\"E‚m%¢àÀ’PX›Á5\"LØßÃ^Ø¢k~Äê¢rÚ!GeiH—‘äF	i }¡P4Tû–@ QA°6\0Ä}CçXaÈ6†UìC3Ù„áÌ:§å\0ƒ¬­\r¼3¼U£Œ>¯*Z‚\0Æ§\"´ˆA„6=Ó*_HŒ‚âŒÛd¡6… \n (\0POAL~¯µİäæânPaĞ7© äC°iy[)\$~Iû\rêBV9l‚›Û4)3’XÄH	#~l *Ru‚~”ˆs@‰ıâY•GC‚RH«™THc\rŞª\\}høc.”2 ¨!Üz.'V1?8S \$:‹€‹CI,]\"D…F\"J‘;4,d\n&Ar#5°07&äq=1ÉAô”bÚƒê<BurK‚Ôß	S¡|æúN’Y6C	m‹gU£Í®l»õ\$âˆˆ°Jì…Éy'~åŒ†	xDxS\n•d‰Bâd\$uf46„š,\$\r\r†jŒ1UægCŒĞ-¬G56WâN-A+#yjB Œ')%!ÂZEƒÁÌµJÉ1’£±C\r1°HËV±Ò•ÈÅMÖ\$æ>Æ/t‹Õ%í,Û%ôIWåİ4-í\"T„ÃÌs'qÈ´!©¶h\\yh6ğ¤ƒ[|«ı½agd„4“¦İ–‰%ZiBˆTxØM\r>µ—„j„p–|[ª	e±à*&åMÆÂ´ıj#ÒÆøİg\$5Õœ‡ß…ã+	%„ı8òÿ‰Û¢påäßN	Å9ò1©1lMã>^HQ}¨€‘Kh•ÜÁŸGõé‚ÉBH\n#˜Få–Œ‚`oU“ô8Àë1cØ\ns<2½¥’V©è—Á¬0à#õ6‚¤„Ô\$ˆ3˜F\$7JYîĞf=!¶k‘Èç+gAåóC²[‰r#%æ¡¯°\"K Ğ½Ç¨uüÚ„9JÃYjp÷ŸZTuÓ“-ı/i{ß~Ò1\$:Yó?(¹úƒÉ)‡A4/ä8ÖˆcBŠlñ\"e\$·‚Ö«m~|²›bù\$H€A\nP „0Áß;ÿJDy'8^¶™“E‘@À_`f¼¡ÙY©DvÀF²jEäFO<¥÷NP½v”’’	2%H5e#„©É‘R\"v½Tg,¼¦­Ê½‹ÏØñ‹x9VŠ„à©!ƒ% ¼ŠVp¸jC<dÜÖ¢4CÇ³ædQ€2E-›eBüT¸µC¦HnºÇe„s†éjÌâ\"È…‡l¤'v0.ß¿‡p4ƒ’¸¡!#Mó9ÌT‘’¹»‘PÉ›âÊ‹C{%ë¬æ’£ª)û\n+ì(Ô³Ú\"ÆÀÈ3cz^z³Ö0æinôt‡~\\-ı&¢òÔRÏGMı\n&^Hñab\$½‰İš¾{OHpCÅÓË9+b(zó¹¿n¥ÌQøw9š·F8vÌ¼±s…lİcBlç©E†î²ğmÌ7Ÿ]Ğ;C\"‹ˆwÿ\nŒ€ûŞW,~™Î6/±ş‡±°?Wıaáo6úØodr›¥›ƒkú;Û¥şŸI|7ís­ƒ}xtµøã(ë“­tÂß ßDÆımş-ŒkcB¹OÖ3ŠdÁ(¶ş®—\0ğ\"Pp§*c\"pÅö¶#vÒ#Œ!\r&Âƒ–cçö%N àËö%æl¨ïÈÀh’¤­¹ïjÑ¦€èãnpíùfÄÁÈÆº‹ŒdTC°jÍ¤Ff]Í6¹LòğhÅÍ*½§8œ(©­,-¦ÚÌşÈ#jºß¯Ù,ß0ş&ØrÉ³®–qBKlïƒ„!Ü\"Ğ‡M-«;ëÌÑOjqbèÍÛ\"¯ƒ²Ñè’ ÎÀAk±	¼©¼ZÏôÛ0ï¯ò\"Ç\\\$¬ñ/oÎKMâd*àì,ÈËŸh¦2dÔáO0ÔØc›ÌÛÌ2oqC‘\$¡\$ÌhBâ,:°œ\"Fìd‘*“ÂÑo2şKO†9‚Æ\\‘;1oÑQ+ofH”ğÑP_ÌğÍí{OÓàÖ…Ãæ¥åh>Ï2–\$­QàÑ)_i¨—J\rAõ£ÊåG³ïr—IÂĞH¢ÖQ³ äW!Oµ!b‹oÀc0üÖ¼Ñ!^ÖB‰îİOŒc¶,²\$D¤Î’\$ÈA%&ÎÈ¦[Œ=öél‚~*„hÇBâD‚ïV¸Pd%¦6Â<;,İ)@g®¾!l(s…ÔöâßÈ¨à4DIàIZi»G*ŒB#ÄÄ‘D’·î¸g«\0aÉ6(.v‘PD¶*¶(îBÅÀZšİCMÊs*Œ\"ò‡öñOÛJn\\RÊ1Ğ«Œ«0¦nBV­lŸîHHÉ<Ü*®âlãL³3#1bâ!C ùï¾ÕÄ8Ã«÷ÎÜ»â,ê„(½l†eJşÎ‚ş.ğÑ!ƒ3Lb/6ä*š%svä®äï‘ŒgÏê	‚k€Šg~£`ÈğŸ6ó¡ĞØdL„)\$°d&É-Ö‘ŞgfÀ,8Z¬•­ÛWï`·Æ0EfÌrÓºo¢Œe§\"Š†,Aní*k‚ÈuÂ\$!RÂ¾¯¹=PŒ!ÇA@\$Îå¢Úí\0ŞÃÎìş¨˜Óˆ à(¦,2=3íÈbd"; break;
		case "hi": $compressed = "%ÌÂ‘pàR¡à©X*\n\n¡AUpUô¤YAˆX*ª\n²„\"áñ¨b‘aTBñ¥tªA ²Ù4!RÂ‘ÜO_ÂàªIœÂQ@Ìèq¨š’*¤‹Æ`¨j:\n°	Nd(ÒæˆO)´úŒ²Œ‚§!å\"š5)RW”¨	|å`RÎÅ‘*š?RÊTª˜DyKR«!\nØDµJ¯\"c°U|†\n—ªÉÔ³u%Ãg\$êI-=a<†fò‘HÕQHªAÔ´•%Â‚¤[M ©ª.í_†ç˜ëbËQ–R\"#Iùr“·ïîpÛ¤¶GªÖİîvIWæ §Š¤ÃÇRÈ¹:¦“u tn0‹§cª¤×vµ2¼Ÿmp\"ïú\næ!(+©=ÏJŒ×¡îi>ï¦­ªTï®p[Ú&Œñ~ù.O©®¸Êxë®HºÕ»¥<(Ñ(«¶/k´§¯Íª4µ;lÑ\04d³ÎëEkLZ‚Åé4Ì#\rdí¤CÅ E¬A<›>é	â¼R9Ù†§Œc¶[¢Œ‹úÊ½,¼ Í\"òzzRDìá<ò»ÊŞÍ6’êƒA±Dº§±QD?È)jğ5E!CÑ‰Hš3Lâs(ï›¦ìMs²­>A\$ÎÖ+HÔ¿³¼	6 ­Ì%DĞltÛ¡5F#L•	4=D½3'>ë,¬Å*Ñ8-h*İ,>îºÙQ,¬½0SM½'\rÈ‘„G²‘U4NêØÌU‰ã²R±ÒxÁ\"òíšÑ\$ªy8µnÚhÛÃQQHÛ¶LäºW^Ô«ÌÕ»‘\$\$·óá+ÂW’yÚ÷^ˆO·Lé@À)ä›[I\r¹QmRS¤Ñ¼Å.0îãh-Fò[½Ê9øÔ•B)î¾÷ÑjcˆÀx››AÔmMKÓ5[ø÷a½ ÷ÒeD8ú.º#FÏÁ`@!\0Ğ9£0z\r è8aĞ^û(\\0ŒƒhÒ7£\\7C8^2Áxà0c˜ï¸xD­È*bŸåM\$o:.\r-@xÃÀÓ\$ı—·š'^ËcFŞa4mŒîÇÖ|SœÅ>YÏÉ<Åÿf­};¹ÔÍ·=ãÏ?ü¸™§œª/¨_øKog)äŒuÉ.>'Û[³Ñ[\$~;ª­2y=2tK´Q¾‰á#ÒpÛŸqjUy.<nêš^!ƒß©NŞJRr­¥ÑhŠjÙò7½JOà[ª]puTüÖaêDîÄª¡Öšc™è[¬¤ç—å)ÕÜMìÍ4©a\0¶©4Ï\\æ¿Åò€ÈÓÑ-‹Œ‚¥—ª¢ šë)ğ¹\nW4}YÍtÉ@Î’Àm@PS\n!1B#ÚÄ\$	d0iØş“;lPë:äj“baï50…—ÁX–ş!:	‹Œ ç—¨ÓtQg1M CÆmá½6æå&C¶á\r»Š\$ÄğÍÄ}LÿpN\\Ú?ÃF¿(˜q™“?ƒ\\ğ\n²p¬HØHéVR±( æt ˜äo~1Åú‡.ìU6|-QÀH×AD‚ˆhfŒÛ¥Ö*kh1˜9Â–Íº_DR°9¸­¤	 ¯±Â¤a.AñYkW•¢Ã*PKáIkâI–œÅ#ÀšDjqM†z{Õ1áU/ú*Ê¥dĞ¤ÑĞ33©N\"Øçút<A°:\"x~HÓß3,ó².Ò–AöSŒ\\Ë•2\n­„úâ:FĞR ¸ğ¬ä2 sÉÔ²7B!¬’¢á©<§âË’ãË-§±Ë0‘K)tPlzµ®S^‹¼†°İD®±+\n_m\rv¢’ˆ%9´)DSŒ“²º§àêºm	\n47£0HÓ„™3…Ş£F¤Õ³XkMq¯6ÄÙ3hmM±·7äİxd\rá¸0‡@Ó\\ÛôÆF¥>\\8é£T×AìHÑÈİ§B±<Õäõ9°GDjBPÚ“6SÌ	„ÓoaÉ“7£µ	A“¨§,ta–Ö	˜»ÖcS¡¡7ÊZ£Ô“Ê^_™hq…I”ö>ë¤eTfÕXîˆùÆùˆº“Qu«µ–¶×Zûalm”;¶vÒÚÛkon-Íº†Pğ s®íÕ¿ÌWlcŒåªu1qó‰ù¡g¨U6¶S­JQ£z˜3ğ£Oò;\nê&åêt˜5N,ár… œùa\nØÙ2I,™Áö®g\$ÕJ¬-œÊ£”2¤2J«J–<bpî‰pE8jOQÊ•Ğ™Ò*ŒH„tsfÚ…ØÇ\\-\n (NüHíß=Œh«SúôT	œƒ\nW!õ§/´°Á!(–k\roƒïA?|JlèZS2”4ÒÔ¾FRÅâõ\$Šsil0O·ªƒ½”óš(Ô3™=W4Öz¬/mÌn*4CLAEFQÄ•¨%<ÈO	«b¼0¦‚49ƒ¤”ÁQY”È³R)‡vÌ&‡e‰½DÅ¿-@Ô¾O¸?-Ñš.ÑõöZë,÷Î#úi´BÌˆRÉ©Ë4çˆ¢ ˆ‡)Âc3iı°+ÆÿÑJ»VC•1”Ò;–˜NE#Z!0‚îFŠ&}@4±!JsËf¦šŠ‰)j(ë™DÌQ¡@'…0¨F£S·SzŸ|§ø‹z3¿B“ ÷¾³»3¬Y(>V\\÷Áhë¶¤ŞR»bŞªˆ÷…B±\n\"a.&T\0F\n˜Öİ–hï­J*PhdÄí\$ÓÕ“Ø.ƒNÖh»´Ô‹µñ}¦Ê—|÷Şı3|¹Š×Ğ›cšŞ’ÅPWeB}›>äQŞ÷\n£'k~õÚÊ\rºM>´G¦Ğ]eŸ‘O‘Öš>ÄÓ7Õ˜·=OfO\\yd7‡DT'¢í?/ãPhEÛ10ÜœÅfú»ªf‘Ç‚MÉm?ñNêÊkæµßz6(#ï¿dşã7ûéÚ#Z±P­õ	â¯¥Éù_5)inV>Q@g¨Ê#CÓQ&Cİmfg»İ°±î7\nE¦´\\Ï½¦‚“@• u4š–3ä›M›3üq‰¬dØ?|˜§˜8³ºşx{Ë5Škæ£MÂŒd”Êt7—\0yñÉr.çDÿ…şñ¢^³õşÿ\\”µqßI6ñ¯˜Ån\\Á,¼G¢IÚ\\/„z…..è¢ÑO%e.ˆË@Ä¤ªÀNîvÏĞf‚4PçX†ÎàåEœ#âxÍ¥,\"ì”Ë	¾`çh.ğRˆèJş'l-ò„È¬ı„ÜŒ#4=KÔz+èÖ­ÚŠä~ÕlM¤ÃLšïN%çtù§œ°¤P§éâ·%FxGHÀ*„`Áp’ğ¸Â«Xˆ:Ş#Î	 Ü\rÚ\r+°x Ä)B÷Æ<‡\n\n6çöşJˆcO/d‚lş†Â:ôˆ¤”…l×Æ±8Ğ°®öÀ=°=ê@AĞı\\`Ï~N­²íÄè¯G\nAIgü%0æhO\"€xgŠàAKcŞCG’x£ûCGf\$9¤tQÊpSB0Êx3Š|áb\nL‡´N<²³…	Ñ>/îJ¤Ä)îâæaH1AEØÀÃ¯ğ`{1†w°¬ÿ¡Iò;q–3ªKÃµ£1J±ä#¬–Ü+Ô6Ñç±”;­Nøm–ûª€p¯BÅƒÖ*«ÀCÉ¯ÑvEz¦ê\n§Q„Ó1ŠR£o\rnuè'QfÀW…/Ò\$I1Â§r,£Í#Fa#‘°’R3‘ÕÏÕ±Aøx%`Œeé&ª6xäå†Båà\r\0Ækğ©¤Î É½(GRåäm4ôE“%0ÆûRB#®`ÆÓrœ:µ)²€¿2LñOÍ‘P^ë³ğ·qt9¥ÖA\rÃèÖÀBÌQÖt2ĞvÒpKfb^Â}r|:è!Äe¬c'Ã\\ŠN¾ñ†_onµÍ¼D.,yRMî¨AÄ!/52c2Ğñ1É°eîó>vm>åN\$22F_4VS“[ê8‹Ê96F6Œ½Sn‡sp·3'5S~ıÓ\\V‰6wnÛ§æë<é\rUÍûd@ó‰\\#„sêz°Æ_áIÅˆˆ6ç,p>¨Ò[<Èş½ŒPNÇ:³šQPjUw7k{5-§5n>prÊq¦B(ô4é]:eÀÊ'\nF®Æ5'ÜzJ\n…dè†Ö@†®`É\r‹·HÖõ¥:íı%Òs?Onæ§\"õ‰5C§ªì337D7‡i7ÌÆòôMôQ8pç7³F4Jô´8ôôX#T]DF_D‹ÔŒ(¶”t=20éLEGTŠ‹NĞ„KqB3õI´‰4òïE´–I­4Nº#øÿ.Ñ3¥3´s4ÛòoQè4sÅ<ñEØÔÊài¼\$³<¨GMrlÊòp’¬ÄÉ\"N1üW®‘	KÚ‹t“64ºÅ³Òğ’9´ÌB©âŠôQòIÎÓ“	uc·I´½6´öcÔîo p†Y´ñ\$Ïì Ó•>”x¦«@l\\¯‹îs²Ì—ëz²2MU¯¯Uç£V%;K0Îóı>­Xµ‹ğ÷u} „\\ZÊ4İ-2LRzÁ4>[„É­ÓWiyZ6˜5SÕR®™X#ß%Ä°xıu`Ïœ}‡U0HÌTD‹D5#_C´7S,6tsJçVÿmJc·_´GLaUõ9pMÉßUÂJÕ¶‚Ì\rTµÿbä»c5ö;•-I•L'–AYômTt«dé‘hºu°SW•E/§ú¥¨ú^Ë¼KÔKt	%#4(; 5QÈnÊèí[)¿^èút‰Q¯:öÖ\r_Õ8Qí´·`”÷V­k¡	o_a¶«köÂ£qàÄô·õÊğZöôYçõfï@/hz–\nŒ–(ö*º?¬VÔ°ÏÙïk*¶5IVûEöb\rHË·ëöÊ¶ÖÏHw ‘@ö·_—/2¶À>÷\"¥·'mµïtio—)oçñmõpÿ÷k´aaŞşk1r´Óq÷BÉùuóqÕïuË\ra–q\n)_quq´…tÓxÑÊÄ:u÷ewWš„·‰w6­v—tÈ4y¤\"6í‘v“zw³b½·Ãwé½H4ùsw8ù|©w­vwÍ~0»{‡ñ|î~wXÅfŒ[6_cÊ©æª1¥k—±mï£W›6üuô¹yWÛy˜ªs0az÷ëzƒîè¨èÎtÇÎü­œËª÷…D\"‚Ã8İLE*Mv¶áj†Š”tõ5K÷ß#öõsxpñUs‡n—e²¬Ããß\0sÈA#h#'‰g‹S/Õ†³n¿mõ\r1j&dÓùæˆ›–JÑMÍi	Öƒ­_‡„# /§¸¼iú\r€W\n¯%MÖU8àÒÂ# ª\n€Œ pê¶Ä	¶=ª¥[…^:CÔğ•{\\kø'xkôÛ-Š'+WT6M7øù'/š‘äé‡–KcÔc?¯Ÿ90¨~ÉOŒÄ&8<ÁJø6rÚ2h±²ÁMĞ'Ùda—¥’øfMÏOŒ‰ÜÖxÏ–˜¹øØÛë?y‰=dj¤–ug‚\n¸ª.\0>õW[F_‰a—æ,9.J4s\0ĞÏd²rX-’pìr+hrÚ;§¸aUÜîiÚÇ'ÅÒMx™Å ±=5‰ºu5š¶‡ŸE5¸Ô³× ¤‘ ”ÓƒÕeL#ÀÎƒ—¹ı¡ø¿ I1 ™ï6§ZOA£³m s¦¦bB 4{!‰—Ÿ—=GË}ó‘7SZpÇ\$-:nşì¸šó‰PÈƒLLGõ’BGl?úƒ\$Úœíù´au1nzl•ŸPGt,®MØìwPfÃ‹Åß¡ég„¯ØÁF8d«V\$3«ŸDpğ'V‘Dù‚œ~ZØ3Ú0¦‘ ã·3—Õ>Åt{5ÒkLJ§ÿZÎ÷©]1õ<ÇÏù•õÚP–‚Å18"; break;
		case "hu": $compressed = "%ÌÂk\rBs7™S‘ŒN2›DC©ß3M‡FÚ6e7Dšj‹D!„ği‚¨M†“œ–Nl‚ªNFS €K5!J¥’e @nˆˆ\rŒ5IĞÊz4šåB\0PÀb2£a¸àr\n#F™èİ¥¬äQÅiÀês'£¡¾jbRà¨a”É<4ÃÍ&ãÖ8¡12¢™êk2ÙN—‰é†º9`°“Si”ÎjHjÓ¡¢xÅHˆ/¦IÉ¸ó*,›Î¢ØËG7ˆ#IØÒlÏdb{“©ÀÈa§DÍH™‡e•dÅMÃ¤nêMi“[.?+Ù’›Í‡“§\"s0‚ºşØƒ.jä/\\¾d¦aßŒà¢¤tä¥º¨xòÀP²,Ë@*ÃXÜ7ãsT9Cxä•Cœ²6è³…§£›Š8BÉèà²c¼,2%P:Ê³¦O‚FAJ|šcJœ94“¶:(I²Š6)Jbœ¨*@Sƒ\r Pˆƒ\"ˆ“Ú4ŒD”ËÍ³ö¹F\râà\$-f=9\0P2¢éãxôˆ.8è1 Ê‚àÆ¡³2°‹_0–`P”>“ìÚäNäÊ@ƒ¶£l\0ÈCĞ@9I‰[XÁ¡<šÄD8Dƒ’z0Œc\"9°c:GMCC8ñĞĞÙTmÔQC X‰ ĞŒÁèD4ƒ à9‡Ax^;ÙpÃK©¼,3…é\0_qLV„Iø|6ÂÍ»3BÃk4ãpxŒ!òT*5Â6\"òPè9£Z8Ì=/ëÅ “,9´l;Ğ‡©Œrz‚–x\nó½&45\"r24\n÷ŠBı.(Èù\$ã d\n.E’P£S&'¬· àş4ks¬Ï48òË@\"êºÜÃ¢¢·¨èëm\0. Ê3#ª6×˜ê2B[z´A2À:Á£Ó1\riXÎ3§c<Âƒê+î	\0Ğ£•f6IPµ]I¤şp¸0¨èÖÈ\rÒ°×)e'%Ë,óh»,¯QŠXèiæ®6H+ŸOcİ%\n\"el9rL(ÎŒítuÍºtµ	8¹˜fÒbR™s`8jí‡ ïH§Õ¤î2Öl·cÑMı#¹ÚBƒxß@8Ò:Üè¥°c~º)ÂÃ|Èºë¢(æˆ©p\$µ¾®(ñïfÿk#'}ÏR\"]QSsQÈíªGÛ\"~‚-éí{o'h ä„œ‘#B„<®µÚJŸØsÁ\rt†`ÒÃ©;€Àù‚ĞÁ49Ç\n¡cT Ù·~ğyû†PğSƒr¨]!Ì•Âhy@Q3&ÄÙ¯nÃ0f&e •5%¢Â o7+˜×°ˆ•*§Í(¥÷\nUÚ÷\$Œ3†/Ù m0lì2‚€æ\nLaQlÀÃóª»Ë\r&«9DeP~m‹KE]†8V•Ê½6‹a,EŒ²RÌë9hÀ\\´Ö¨näZ3åÒ·ôŒ\\çê	°Ã	)ôà¢¨•Ù 8aH)\"ğ{…ĞjsD²#µl¶UÃ„ÁÀ4“´X¯ô|Xkc¬•–³V|sÒ!kBhQ\n¤RİOp8	4 œ3¦”„œ2Zd ²&!‘é¤Û%äÉ '•N@A•:è\rÈØrüSO6Ñ\$IFHNü4ÄŒ1Èä\$¬\\aò6ä,9FÃ:ÇÃf•Ñ!S-˜—=¢tV&”åsĞgA\0c–ÇL4¯8XfŒ,dGD1—EŒ!3ÑLÆÔiÍI‡\\Tº¬P@@P¤Hî’\0POÑ³×\r¤ªâ‘?ULÖ7fôßœ>÷‰©ÌS«ÍzrüJ†‰OÌTšâ(ÉnyÑ ¾ÁbjIš'TĞY	UÄ‹r&Vè­X°Æ\$X”\nŠÑ–’õêÅZ«•xĞ¡ †ÂF\$aétº÷P,Áp 	c^ÀÈÇÏ{˜±`ÃŸğÂ‰+%¤¼˜“38SÍAô+€ÒÒtS¥¸NhDi¹ÃTcŒ€tPaí0òl”ÒT7…¸œ£˜NÃ‹Odô3!R%”Äm­ÈH1¯G¯q‰ª'Ë¼Ë¤BÕXP	áL*VA\0C`‚Ù»0çB’Ï>\$åş¤evÓY³Ap6YU¿rğZ\n[¨ ö†Wä\$qW¢ÏUaŠ‚\0¦åI-Mi”t`©Nœ“&zl’[œ§“¬†{eşw! ÖÒœÕ+/Øì€«šM#¨:­ìÌ‘ÁlÎŞ4L°=2âM³Á^2e‹FÒ‘BC„Xì85¦¸Ôm˜tR¡Á©³İJx#(\0Æk”a ÁØñ;áVjÛÙ<–ó;ÕM\nnP©ÈÕY`Şšnqty½52dÕ]JƒÍÙÑÛ>—¥–Oy“'!ç\0 ¬Z©–mtaˆgÃy“~éØ¨&+vOÕİ8\n|¸+\\\r¶¤,	{âĞŠÍ±Y<ˆÄg\\Ú„{±q%ú_³	Yt7¬òünƒ`u‰åÀ9Ñ ÊHš³2y¢ÁæºÀÙ×4¬Gtt™˜æ>oƒ(wa¥…>SzBHn4Æğ:F»œöÃq“xo'ZéØ1éÈYJ6@‡<S±ÍX\$âBA1A5w)2:†iƒk.œƒo]Ã/?†ñ¯Î7çtmáy_†»½ÓºéAåÓŞİÑpjRiÅo°äLR‹¼,‰#Ó•]ÖXwa*@‚Â@ ¹\$04œ(mpÔò#Dµ_–¶÷k9)sr;eáÉ²@^U!Lö.È§¶]ëë­U=‰Û×BUq°;€ÂÊšj»ì0z—2œ±Ap	ËÁ¯¬”óÚª‡qàıÑô÷péŞI÷eï„ë¿Äà»Z¹ğİ»Ä6oS;©cï‡½y(ÛßNÇ–%T Í´ÏAãYQc#‚ÍË¹š?Ø{Â8¶yº?£ÅO¡ñÙt˜#¥&„€F&ä”clÄuZ†éÙÊ¼Ÿ¤ˆQ²ßÎ<q¦ÖÓãÌZWÄ(PÔ6À®Cİ«jgë¤B~X>\\KX§™İ„€ÒÛÌ²«¤Ï`\0½@Â¼|şílÊß&`Æã¨“pÇa,[#;ƒC GÏ ´C¨«æ*Æâ:\rƒlH06#L<Æ ~ğFHƒæ2Ã0Ï04Ö†\0¶ŒïX0íÎŞâìiKCğd|âš'i<Ï\0ÜÆ\0,áR@«Xí ‚1Eµâ43¦'ª\\:ƒ k ˆB àFâö\nâgÆ´]&Æ&¢1ÆÙÅD\r,œÒl…\r0ÖÇì‚Í¬Ş€‚RCŞIÌs‡æ&M\"<¤’İ-ì-†dM€Øä,VDš’\r¨Rsj\\qKe	/ş] ÈGIÔ%kâÎG|Î­…Ñ2Yí9„ ÈéäŸ0êÍ¬æ9\n°‡±N¾QB3DBR}ÇYŒğü'f}ğ€vñZ´1vu‡Mqj:@Î\rF@§–gÄ\$s‘ ìòöôï(õ/\01–‚ñ1¤ôÃİ®şòñ³£=ñ¢ô\"í¨7‘¬´.\n8,Lá19¯ÃìJá\0Ø¤1‡‘ÜàÑã\"kq~úÍø<ñ¾& Æ\0@.Ìz\räHAĞ±k0Æb-ã/\"#€fÉÄ\rev\$’\$‰!†\\yÊÙ>¼2@b‘#’Uc–i¬¤zM2TdÜ„PbÂÌé©èq‚UÎÄò\0ÿòÑÍ zPÇf[!Î€äh-È'u„ƒ	qs*¦*R#°‹2¯gÔèe\$ÿ#Z¥Œí+105J„ÍR§‚…,²Ú«¨§+°ˆ´'¬{é*lÌ=2ó,ä‹'pĞçv	b’Œø& 	°î\$(##@nlhÿ€Î5\0ä*D_™+lRg™±g.33óÒ¼´ Œ’ğßrúÌ)<-ûG\\Õ¬³5F¶ö’Å0† Ù5óc4­æ#Ò\nÌ`zj\\;bE\n¢˜yç¢zs9Sš>2í§ B³sE:§¤¾qg5³µ9Ós8F`-¦`?³É 'Ñ0`õ<ò+6Mğu3ĞfS=âÀOJààÉBEÿ?h,“ö€>–Ê‰@Sô/úk`(T£3ñN8ä3ŸT*S3±°oC(Û:kB\n”=/Œ`ôDä3<'Rà¤­/ìÔ´L¶OD&DÅBô`ç„÷FiCpzù„òç¤ù>²@ÂÈ4Óe?Iß\$nm8£ñGìcåÈ<m“€ÊÀN1nÏJ­g¢•K\"dÀ/Àğ&IKÔ¯L4´4`	bÒAì–#°\$ÿ\$\$cÎÕMm4cğWñÙ4ÍOF,HQOÎÏOuõOş^àØk«\rKÀ]%Vi­’6âê ‚\r ÌŠdt%@ŒÂI¾¹jø‚àª\n€Œ pƒèí£ô%Q¦‚ÇºD¢ĞÏ.ÎìU\\{ÕcK•ZÃu`&P`\"\$\"‚,\"Gä~‚èrBD\$’ˆJÕRõ2@¤¥¡C\r`ıP..”‰G+ø­+Z£Á%î_7KZ1Ä%9AR¼YD¢w(ZØ«j\\%X†\0™]…RCÄ8æØgcÄ`„ûç‰m,ægoè`ğ||Ô|,¤6á´Øü%üÖ¡B¼ 4Éã=©óa¦ûbü&\"P<Ö„.?oA„%!Æ|‹M¼»…ÿ\0£Û*ÉÆk³î#ÛY=aå\\r`šÓ.Ò	±2q\0„ÇGxSÄÈUÓ;Fº\nÅH§É–R^bæASx”s-IÓx\"4œ	Cğ`®v\r–i¼ÒªİbcÛcB£|UÀl–%I® ìÊl€ŞNÀîİ† a8)ÀÛIÑŒYòf‚Äª.¹m¡fÓÅ@@Ú\r "; break;
		case "id": $compressed = "%ÌÂ˜(¨i2MbIÀÂtL¦ã9Ö(g0š#)ÈÖa9‹D#)ÌÂrÇcç1äÃ†M'£Iº>na&ÈÈ€Js!H¤‘é\0€é…Na2)Àb2£a¸àr\n%DÍ2Ã„LÏ7ADt&[\nšÁRa¦\rH…ÎŒ4cpÙ\")Å¨ñ@QN¶i8Míğ›˜Å'­È‹&ó¨€Ğa;Dãx€àr4&Ã)KFÊN“¦Hèh­İYËÁ¤Û7_uÛd¼A<7±‘¸ózš™öZı´&ps¿àvÑÌÁ¯w¾±òQ Âp:ÁHQ™ˆ…KÁEY¶Pï8œç)udŒ†üşR sÑ=qqÌæ;½c\"DëN¸@°<.8Â#I0èÆŒ£XæÒÎB|¤iRŠü!(Òä‘,ƒ:>ƒ%êüÚ§º¯££0¾I«¬1£Ä#Œ£z%-Ëô&2«ê:È@P ¯Aê^2-ÎÛ–4‹š£X)¿Zº9\r©z&±Œƒjj¡¢Xû ËöœŒcJä&œ¢Ãlî4´ìb ¹¿¯üâæ4C(Ì„C@è:˜t…ã½\$'SÜ…ÏXÎ¢a|û\0C ^'áğÚõ²I¨ÌõËª8Ş7xÂ\$Bƒ64£Rˆ&Wz	J°|Š*°èĞèºŒ£cÇb®{6ñ£tx¤ã¨+¤ãs‚‚„£\"7<,BXŞ6GJÂ´‚ÜMí\"‰)µu\$H@'‘Ò­B%0£b ;Ac¨Ë#Vã@#\"Ã;±Œô*1…ˆqœ˜ˆ¥óâ,ñMÛŞ¸ËbíØè( —Q* ¨:Ëà™]åc®Íº¼2:šØèĞ¦(‰€PÅ*¬NCˆØØ‰ìèÔ×Z,5È„:×Ã™.¯ºšç£Ê|ŒÌ3Läê\nMÚk|££(è¬‹b\$µï^Ñ	?R.Ÿ_fMò!jºh8` R~ˆ»(…RĞ¶pÛ\$ğ(óXÖi9‡Â^3\r(­ÆĞ¸@šÂïj¶º³œÓÖ\"}%¿ô{øÊ<BE_=Ã5Ö_Ò+Æ¤ìŞ3Ëm.‘	vN¡\"Šƒ{+.·Á,üM³xÍ~¶ãxÎšt\\<§(Ç9Î[¨ŠjİŒ¡@æ¨Hëä\r˜6xi¨Ç¦ÉeV”;.@ Ì3å@}z™PªD¨µ£ÔŠ“R¯éL‡%6§O™aUÁ¹Qƒè\"½È£˜/•yğÄVÔèA,Q,›pÂôÉX4¤¡O Hâ…@JAÀ5¢”bR\nH;©Gò¥ÏbšSQÕºĞÒ«Õ¥mÀÎ.§0æ‘Øh\rëyz±F˜æÏáyL:ÔªÂM²uBÆ=Œ’ÄVC3î\rH0†8&¸l}\$pË×æD–ğavI‘æ&ãüóßJäzh¥<,hÖA	EÀÒ‚ĞÀEBQ£”X¤’?B«È(€ YÉ‚L‘|˜‚~\nd©„’ä‰Éå/Ÿ´U2ædÍ™ĞÊ·›ˆt%†¥4 µÈåº BF|£Ê¢L#Sesq˜‚äÜæÉÁ§U!¸ìÂ@Ÿ•p5Œ& Î¢‰IFá~'WÜÚa8aL)iRRf8.,4™€ÚòÀgİ~ÏRğPë2ƒêä:†ÔÉEK¨H×PYA>’a3&¤Şy DXCHk&ît’La1[É¡:–YÄjT(q`HN}©îş²dšDà1®DëIÊä'§´÷‚\0 Â˜TdáÈ>ÂRIdóc¨•y%r±Ìj[#• ˜¨PÖQÈkrnV¥¡b~b©ä'‰r¢r·çÓ;	“îZ‚4\\Â0T“é-Í¶ĞäDÅ-GD!©€È°c^KÄ¾U¢xÂÂxNT(@‚(\n± €\"P˜l€\n	Ò\$¹ØeËfÒé–\$ò%³ÔŒÉ-’Q¥¸*H•˜M*:h0Ñ’ÇX¹Ö;ixµ•;È\\ñ\$vôÚÛó˜ùÌÙ11öíZ°U¨“î+NjA¬]ó—Y–=Qˆc²PSXè<‚…b;W”sš…xÛ2‰)'dù?JéRà†SöÒHD`¢Åaíeà6Aé¹#^øœÒÜês²®Ãy:–æYöH2\nä`e\"aÎ)6p¦Õ®ˆ™ÎÈòÛñš¡İ,ãp‰µ\rÑ¬ÌKªôWmëBK,“\\tAKÈm9‰*¤&•‹VaÎ\rÖœ§„ãXcÇa\rBó%7.RfÉˆ1­k[‰é]Ë‹YvãDñ„ÃyklTGT¸—‰Ö}Vû®±ÉÓ¤\\ğ0¨C	\0‚•3s>îL˜o>éª»ÌĞZ¾'r%õ0#0ß–ğ/aj…Ñ¥—•Ç^!±@=Ó§ª]FÌgyT\\³s8'¥é*“Jn(¦œ9ÌÜ”‡+úRf·%úä%ilx•âb\"¨;SÈ‰ˆÑÌ%xËŸ8‘È£	#Ã^’²b«hÉ/§†b¾\$ˆ†J!,N»™2L\0Å~¶.¸9hh‚„‰FÃVá@úE³c ³[àl£d`6p¤QQ.låäƒ^V“öN¡µ¨6…¥¹5è¹X:Hñ}Bùµ1ªKT4’%¢ÿ¹)1'˜\rskY*Ø\nöæc“¯uù1«÷^qÈRc?!äŠĞ6ê²ˆ’p³K?P†Tx‚!ê\\µ2:î_È‰·\rŸ«vÑmWëı3cşÆ’g;#\$ˆ¬­¢YYAc\rœõÈT‚äŸ`mB­îÔÎŠ¥jL‚wèTîeÆùªNi÷Ã¤Â1ÄLœ:\nâxnAÚOB‹¾ÅÜo/ÊÃOjÄx}¦öArÎÉxÄ7Ìİ?Ué}g¢V¨•éâöÂ^Ù=I†À¯™½J·µ9©…zªş\\G`2]ƒÉŞ›™ú„1ò2e„Ÿ^ÇWûòŸ·¬óOq×³ñ“!Æ‘œFC³ÖSm\rkÈ5.{£CäB]WÿïÔùV©,\"_¦Œ¯,|ePıæ27J6üÈÌ)o¬ù,š:`æâLüŒx`Ì¾É/ºH,¾à-æ×Î€ô/«å'XùÎzÅĞ2ç.‚õÌòn‰bm\"&ùõ&ĞmP`í/«Ğ@óîfûp\"t†Õ\" °~	¥ú¶¬\$°Œ\nfÌ‘æjHêî;AF¢Y0-ÏnsBã‚E\nğsO0öFÀlP»ÏZèpzyâ(af”»@ŞN©FnLõ\rI¬ô2ğÚ–æ:\\ÎÜÏc<ÌÚêÊºu'a0k¯6_GğÁ\rkÖp°€!‘CS.jí±+pOĞÖı®İ1<_ Ë\"|âSàÈêBº@O\0Ê1J(¢9ä…ml¤1Ñ`ÃJhÊ£K€‚_ÄÈË´HìÇğDË`ÒË±ú±‰#ûPQ\rlÅÑ#lºZäVZĞpfÌø,1Q¸+ãÁn×\$ğxÎHÖ€U\"öİ9­9ÈÅÍîÜMIfX{¥êXå”ŞÎ\"0Gº‹ÈøkØÕ‰XEÀØjk\"UêÎ`Ø4ÇŠhĞ{ğ\$@Œ­®(¥ˆès€ª\n€Œ ptŒ—\"Â(\$ML1Xõƒf=bDÒıœèä¯\"ÀÌÍ@¤Y%âCğâ\"ø;âÂ£c.Í‚ç'âöñç”ZMj7¢*Y…´'ü[BD	Œ\"[ÅNP«­*Ât:ƒ¬'‡HV!CPH°”}Yç¨çJ3\r¥^DQñ-‘o†VáÒæçÏX\$Ç|ç®c-Ñ.X\ràà(äºàRòf/ÄXğH6&\"ÜŠœÒiï&ÀšƒƒbdcrdÃÜÏ0d¢`îw3bæ\$„è¸m<»¨Úª\nµSAc	Ê2\$ÂÆ,\"ÚIælCÿªÿ.)5ì|#*6Šëª©Ò¥2ó/b:G|@ŞH€îÆ¦Ø ÈEE”dbÌEJ®1¨VB„X2€"; break;
		case "it": $compressed = "%ÌÂ˜(†a9Lfi”Üt7ˆ†S`€Ìi6Dãy¸A	:œÌf˜€¸L0Ä0ÓqÌÓL'9tÊ%‹F#L5@€Js!I‰1X¼f7eÇ3¡–M&FC1 Ôl7AECIÀÓ7‹›¤•ó!„Øli°ó((§\n:œãğQ¾g4›¬ÖÒtDèa1E#2bi¼Èi‹ÂÁD™i–\"4‚‰Ô£™Öõ4™Ì2kìxĞa¯×Î“´êğ 8c„=âíz9F'ZUüAÀÙóvë1ØÃ¼6o©\"téy:ïÊ{ÙLjòsÇr¶¬Øt¹p7×ıl¼E6Jï;òeäÏÉN{ò)Êå±‚qc™Q¾…²î&q¨ä{*8³l8&c˜î»‰3Ô”²ÉJ&³£Mª—#ªú~û§*2”é)¡ğa”àê†¡ Pˆ0¶ÈÒìå;0Ğ¶ˆOJ)ªh#Œ£z¹PàÊ™-ÌpìÇ=+\\l(@°8ä2DÑC\0ıB\nÔ‡8èXô—Ëh˜7¯óR9&RÊÙ(ŒƒjòÕ?¨ ë\0@IHÂ1Œl¢#IÃ ‚!ÃÒS&’PÈâR46#0z\r è8aĞ^ôˆ\\0Ì³8ä.Ã8^’óä\rá~+Æt/#2ì™Jğ¨xŒ!òL+:NKÂ=OH”PÈÖŒªÌ4×	J˜9-C¢âß°¬;”·Ã1RRÒ©øœ:ã²\"ŠGò ß(ÑSÌ°¶„£ @1*hrÜ÷J”ƒ\rãb:½+jí¾!ÇIb!(¾µ@Ü1¶7Õ¾+,Ë²4ÑŒ¨šÂ’[â¹VŞ‚3-ˆ2\"ZØ³X‚Ú!±ÌU²Ë6khŸ%¼`S‘!ÈœÆòÌÑ°˜Ëñ}‚Û¶¶øƒJ+Õo\\¯*håf0uá0Œˆˆ¦(‰€PÂÑ²/[ƒgÙV•tı:\0U“h¡oŒ_ m„1ënVÁÎš¢Ú(43\")\rëTÏ ä#tôïÈh{\"\$°ä¿»ãõ¾k£.€Üøˆ!-Û€è#8ƒ~Ÿ„jB:P#\rFØØÃ’<0óopÂ<ÕõŠMATwÀÜ‹¼íB'ÃıÖ¤Â#¤À#	\"SÈNcjÛwâr’[,\r)3Ê¦-®¸å ¬“å,¦¶ú‘«k”\0¯ÈÕÛKÖ%l%ÉPAyK´Ã„3_ÑÛ(Cœ]“0Üú…ÀH©ë+Ù¢í4=?¼±ƒ{á0ï.—Ìh˜Â+ï¬¹ãà^Iòæ~M¹Rƒ25XÉ8âƒ*œ‘&\n†|7·\\ªƒ‘Ô%Á¸3‚\0‚¥RÈrPÈ—8R „ªD(¥£”‚’RÈÇ)€ä¦ˆp/h¥èã‘ÕB¢Z»…¬“0âh¸ÏŠ”-A…@¦İˆXr€E}ù­—¤J\rBIA „¯òº^Á\0Ã1d2E°\\åaÊ…Pê%E¨Õ¤Cº“†L©°èÃ(x-hP7*FŞ_O¹ÕºØ:C\\Š50ÄE/‘öRcœ)¨1É…*âNF„WB¤İmÂ’Mqv‡„¿”×Œ›˜Ğ Hg¸aŠ^O;¶\"A½\0B<ù ¾<-ÌyPSeÄ6,©+«òL^CÃ•i¥„ìdŒ¢\r&èBWÈ·ˆ€H\n	©67´PFA?\$©¿!Wt`É8A™¯BFK#P€˜;i#%âw”r=¥`2†íÀÍ@Ò¯è4ºWäNk”´:eˆ‹~*´¬èÒôSòş:\$Û69şv(b02¾‘‘©BBÉ	»\n¼5à@Â˜RÔFe–‹Ñ¡y4¤¦P–ÀM­2|…·—‹:\rPf+høEé&|ºA¢&}şÔ2 mÃ«ã%54T…ªmÙû-#P¾\"Bà¶*ee°Ú—'³XxáKje~¡Î€Â¥@§ÅÆ×°@œÑT}Õˆ•9ƒp òu\\Õ¡\\!ZGÀê†v~ˆš#M&V‚IĞF\n“­„ªŠ;ƒ’òWDV‘Ë²Lë-S+èIÍÓŠn™ÀO	À€*…\0ˆB EW@Š-É2Hè[õæµ®¤i­(Ôì²øXÌ›˜OQ(Ö`WË1Øa¨³™Rİ{\r±x ()µ°iRkf§”Mé\"{ôELx©Æ¥†Ê“Ú«Àá‰(qc`oN1\\0B,ÌˆS–¬ÇO×Z¤µ}xXztÎ²~¿2Ò«ç†âNÅsš7ëâà.2¶ĞP†7ç„ö8PÄŠğ eqËìğ`ÈÔ¥­’!Õ.RDlP˜h\ráÑÄ¶÷2Ş’½6ÄÉŸPöv“°«	2!S8S‘}\$„åÈ6æsõºË_Ù¿©™KrİÔ\r+i«-—yo”,+ğ 2™’=MCÉEáf¼‡[Œz¦d3¤L`o=hÒ‰Æf›P¹—A'/!®„ÊDÇ}L©×E|#*½W~L\n:‰¶Ü€¨BH„„”ª\"ÈíMmşwÍsÜÁ¨éº×fĞ9h•ØÁ\0\n]…Ü0®µÌ]Ñ{}¡Œ:Ë”(uày<%¨\r¦fIK=–\$Ñ'?Y±¶öìXÛä§pî=ËLÃ1}ìú…ËiÀM®,h„D²Ëù‚lI2ìŞ¥*`Y„|“T z/×…lÍÅÃ&ƒÁ×‰l\n+ÃL‹,µçlzŒCõ¢ÌìÁ'z³É–“´SÓa·bY“Àr—`(+Ò›kTIÓ­ÛS•a©ˆšŠNÇ69õa¬%âDqİ»éXdˆTe¿eÏ	Ï­E¬¬e·ğw2ÀËUÍy%ÊMf1‰K°­ç sÎ‰%ÆîæÈ_áe%!·?bªeŞ¦“‚ïNL,Ót»çU-¬y˜ØÂaÙy,n\$„ú°Ë¢HokPæ=ä/²ay¶qã³w´(¯÷Î¸®áöÎd+Z†ÀÏêC hÍ¸Ñ’Ğ…à»5xz¸š¯ÎB=Øñ÷+ıòŒÁî÷õ:Ÿ¿Ù~NNş¹¬}€¦â»®Fî_+rÏ½ø}!}ÊÜPô€ÛrY8–ç.EÍñµöüİàÿşJ!„œÜÍ®3\$^ÿ-Ö=müÕ£bĞÀ@Ñ’ùˆ˜7pĞ ÎĞàÊÜO¸Yo°Ìğ`˜º®\rÏäØ”£†\"b˜<m¼©Z[i`>\r¾£) ØnöKª,`B0f#Cª/,Ş•\0êÙK­È&ğZ/Is‚ÈWi<ƒ#bnJ8âMĞ/ğ2îj<\rìòQLö^âwC~Òí3åèËNöıMÚÂ¤8ü.î7pÔúïÖE¨o€Šnª¾ìošíô\"06ÅPüå0BzLâjPz!åîkÂ“ìÎóXmàŸæ*\"¦|ˆ¶§Ü¾†Úÿï–üCvÿÄÎı/^ğqE\0\r7qk Ìblmdö.Dâ¦~ÑÇ\"Ñ\\&m,\$a%¾„j.\"<€ò5&à6†åš7fn%s1˜±\rqKPØO§q±æ+‰ŠaO\$«âÊ,âÒÖ\"üG¥Îò\"ÅBÌ-¾Ò\rÑ®8ñ¿†¶qàÖ‘µÑÖaqİ‘âcmÔƒ>uÃ¦ÀÈ¶ò\n‡\"f\\àÊ¦ËÒ–\$ÑM· Ò#!\"=2J#®5M\"\rm&5£UÖ¯-6…1ıqÒ.í*…1\n0‘ë&ˆÖD[\$Ç–dk4ì\n±Í%±(U%²‡Òf@&d^I‘NléFÏQ€[C]‡ØÂppİMëî(\\Ò®2‡úgÂån^Eè]ˆ \"ş#,Ï,Dt+Ã\"£¬6™ª,}íğ[†~¢†3\rS.¨hGÇ^]’ôJŒÃ@¦ã°\r€VcÂÑ:©”Ù	;(ËbzRú(¢4\"d†5iw^¸€¨ÀZ\0§Ò%mˆÿÎßK]5iLaÌ\n&	Æ”/”\$Ò\$,j»\n¼’Œ=#ÖU*<(Kº¡3Ycàd\"˜\"3&á³F²T¥N?-c:QO>®åé.‚V7ãgÂ#.mT_pF6ìÊ•\r‚ ‰j•\0ì[ŞxÂ56óØ•ÅªC©ë?)M=3ì “Û?ˆ:+ÍŠ”óÔp“ïÊ(Mı?Ó×@ñ=ëÌX-üÌ”8pîcf:%\$²œ“ìÏ¯\$ï‚ÈEr?%¾»Íôfp„ö`|`Ò0\$g\0ÍjoÀÓ ŸB…€ngL½O&uGc~¾¯J9SâÊc”¾\rÒsg”àªj §IEá@€Ø\0ìgìÏc\"\n\n,LşŸBšo)86%ªæB8"; break;
		case "ja": $compressed = "%ÌÂ:\$\nq Ò®4†¤„ªá‰(bŠƒ„¥á*ØJò‰q Tòl…}!MÃn4æN ªI*ADq\$Ö]HUâ)Ì„ ÈĞ)™dº†Ïçt'*µ0åN*\$1¤)AJå ¡`(`1ÆƒQ°Üp9„ ÔÑØbÚ:åW&œëåK•<‹^î…\n2·&Ó(·zñ?B î(k¢\r-á((b+_•SANuº¡Ò›CKÑ‹÷*J\nÂf³YÄz»(ĞØä2´\nº”AÇ²Ù„IÌ›Z9’ËL1æT*])”†fC´ÛW¬)s‘~ª¦]ï[S9ÖÉŸRkÇßğãQî…úõÊŠP{ü©=ÍB3äÈ]°\$Ié”P@Q<ñ—¥ùÎJpFœÄÁ•Hb´A•+¢Dæ·DºEú¦8(arëdŒ\\„•ìª@@•g)^_¥ù8ş¤0nĞ,-Š¤7²\nBM!ŒÑ•Ç1Pœ¥ájs,^¢g\$\"”iüG¤%B…¿í›ªH‘FÄº-<*Â´@«Šò˜±œÄ©`ª’éy.RœÄÊ\\åôÊDP(Kªœ¡,ñU.))ŒdDiëó\0†d:A¡ÔÊUSËŒOÅ1\\P\\œåA\\t”0zŸE¤ªà®+X»8') F®1‘q­rDÕQDTAÅˆõ¸£„™Heš^XiÎMHH‘jÚéÕ´ ŒƒhÒ7£”‘eXÖE”áFíñÍ15WU‘yP·§1R½©İNÇqì<LRT†í©¡@x0„@ä2ŒÁèD4ƒ à9‡Ax^;äpÃtİwh\\7C8^2Áxà0c˜ï–xD¢‡ÇARYœå¡`ã|Ùµa~„Xèb9\\ÖÄ€á2ê›ztjñ&8©™ã–‹ŠVA”±A%¯l	{–tÓ!V!…œl‰œÍ[Z×iLr’\$PŒŠEt©eÅoÍS¸¡5.åLGI\0Qœä­)8”ZÙÊ@A'MşsPyÒKSéaÈµ		Ñô³ò^Rš	Dñ—eÙÌBúd¹\\ğ®™t”\rM[u[UV’ı4º\\T\$ç0\$Y+/Œ›+ª§›9\n­i¤Ÿ0Û P¦(‰œaO!<}˜„ê±	¹K´pÂ9H]?O“iYöŒfÕÚË[\"m ä4Ä^÷Œ¨€…À† }±ø€Í:’ó¢tÄq\\G	ç¾-Ñ@±}(¹¦¤XãÜ)RqâtÊÂ‘÷«Mp±Ş=eröè½ƒ˜DAˆ œ8N‰Ïºş×{gƒ¤BˆÕF)ô†%¢4dz![cÏMç\\Î Œ\$HJÆqbPsg°¼ÅP|\nd)˜@¦„\0XÒ9â*¥ü›Š`‚Iæ,–¤•²XKBô¢F\$†'ÊŒçN“ïã„r‘Ù5)4fä`tM1Q´A\n‡8ŠÃ˜BÈ2”Êrã!‹\\‹>ò\ne’Ö…I@™‹úòSñ™&i0¥’6åƒ€Qbr‹ã4D0gÂ˜ØÉ”Ê™ÒR%\\„T†+å4Ã\\’t.¥Ø’!Š,T¡4îv°NæP@Å1eÓLá\$3ŒA„t! »?‚W±6*ÅØËc¬}²6JÉç3*eŒ¹˜ğÈÃpa¦Œ3¨Ş Má81¹¤ÁvEàù	&­É€‰Á?Z'F–‘¹g.ÓÀç9Z9Í„Ò‰_CİYëÅM¬³2L)yÔ¦)5ƒ!È»>„ü ÌYŒ1¦8Ç™\"dİ“2‰ÎÊÙk/f!”<F`èã1gqª\nã(Ä(äÂ,Æâ	*D©³AW²†‘İcÊ8³¹‡'¤Ô ©:—¥\"•·I+%ëÙ\\Ls^:Í’\\°ŒÑüRÔ+èPRG0­L3·Mµ±K\$ƒPs\nUªÙëtÕœ>%4ª•ÒÈèKsÆx0òT‚€H\n	BCÛyn…éÆ£s\rb)B¦³wD®4’Ú7\$¸sˆ‘rtD48S}€%Áh#X#”G£[+LØlù»I±D/hm£´Ë˜¤¢K.k¹)½æjH#>¼Èûâ¤]q2—zÂMÄø„•_RJ#jaQ9DpŸ¢n:\$ñgf¾gq!‹D‡S\nA[©ÈFˆæ-5&Â	Ä\$Ì×f‹’'x‡N'Ol­?²åä½—ÛÛrá0&DÑ5ˆ'Àp—_˜1D[i¾W§M-tQE…d‰š§ÑÜ—NVS:\$ ‚^ªœ†C¸²&ùJ_rŠh°¦ıî7†øA¤ÅXóD“£Fô#É»-pxS\n„%U¿É…•	%˜¢cÛC8¾šR·'â µÑa“Drµ\$„EÉ&°Ö‹ÌÓj9fˆãe\$ác&e+M\n§ÆùqÙ8'LB„`¨8µˆN\";§b„–U#j%rus‰ ´ä&ñc]«­òF¹²âK‘÷x¼i=¸*ÈAcH\n	á8P T»Ëz@Š.úpÄ%Ä\n„±J2”ê‘gpw\"%auAZÀ÷Aî~o³~¾Æ1-‹oÅNÔYh*ûûe•!÷“5Ô‚>`Ÿrw•*ŞJ¿H›ômüÕ’D#ûåkñi@q%k!éqÚKV“¬{ìƒ0§0\"“-:yS*ålGQÈ¡Pï²cDÑE ‚à…‹\"mÊ[‘«RYöŠ\\e)	İ¤`Anó^ù·jÒİô®5B\"Ó	òÔ†hµ9Årç\\òû\nÔ\nÄÊ	A¢´táx9…ÂšÚ<›Úx‚²•Ân]Ö•]ãêşC¯wt{+äëèjYÓg¾â!©0Hƒlm•^ŸvG{ëìïç¨LakŒ%„zƒºCsò–Î”¥çk&¿Hc»è­1g­!eéºŸ×l<{sn†ÍÅ C	!„·†ñWìıÂ!âDO¯.>kÕ÷Ÿööò\"oĞ? ’\rÀĞ] Ò¬Ç@ò0!6H“Ï¢úƒğ A60!zs!xw/¤iEzEì8®ƒ-ò\n€‚ıHÎÎÌèEªGDxGÈà»#p¾‚œú„=¢<I(^ó…xp\0@à@oç6&™\$ZK`0c\næ#ÎŸ€š¦ºê†Á	ÉÀŸƒ¶0š¯ŒLqïd}Kx©ìVHÇÎ°s	(C4O04CÇè~Át6+lïèƒ˜\"Í édlP\nf.f€Ê‘ \\.\" ØC1ôSøÚ–‹ Ç	`ğ*Waxã)ÒØ\$ÛÄØ[rXn×\rã\ni„>Ç©xÏÍ\0*‡aZvpÏÌ2ğâ~ã%¦ÂÁl@d,¤ƒH4ÃP.&àG^ˆåï#\nÌÂD±,8¦À9C˜¶pÚ\0æîGÍQ¨nÃ]ÎfD¦¦øB¦åÏ \"±\né;£†jÁ\\Õè\noÅJ£§®8‡HxÛÙ‘É\"váĞÎônº[G0sG8ˆé&±™Qş1C1ÅŠ2£(ÊËï\"ÂL/HëÅµ#es\"ò<ïgÒáÇ6A)vùÌ{¦Ï\nŠwqŸëù%pi£zqm'hö‚‚q.ácò. LãXb\ntáÌ¡B !lèNlÒ]!ÑÓĞ±îI*EüÎ!ÂK‚BËñ²å%öæîŠ‡(v‡²¬æ’Ë+D¡Mc«&QÇèõ§Ïr«.‘î7OX0ÿ#ñ-rı.ó.Rcòf0!\"ËÂ¶ƒC*ƒ¯Fló\$*XæRúP£	³'²ùÈÜè(U†Ï!óÜmË4ˆ„úÒç1RêêsVüÓM³RwNLN†U¾Ú	¾7Ápâ…:3+VSÎN_Œ3Q®õc³£¹7o¼ôÂ8G©­·&Ïª‹c6‹¬79ZÂ\"¬NÃÏ9Š˜3ŸS¥\rÍÈü³JİP`bT±Ü{Âm3¯Ì~PlB÷”sn÷ÔlÒ¨æB“¯6±ù-TD´	PJúNÆ±ÑASa3t,ùe53ô\n[.ºQ÷-1ü3ó*TGCò^üT:ú4IB§FaÊã\0Ù!t5!ÌáÄd/à‡©š™ãÈC0W3)/T5EcI(8„tAB)bƒbIpIAôNª°°,·E³ôóirİå¤ë²=LKÅ¯D±úéJm#ôÊ!4ÏB¨xé¡%)x/æ™L‚„P&èÔ´©OhCJN\0tCOOÏGPa47*ôáOµuU•EÔ*!%|ZE1Ì˜/“•C5R);S¢ê.õB/¢ÿ0(\"•LDµP~5T/UD/õ-SEV¬šSÔ*ş/ÚıïíI•KIÔ9Xæş¯îQ†4ééV\"]Y…YuPu¤ş‡TCKYÏş“Á\0005I\"*åM[ÕÁM!\\i:ÿ‚\\õ«Zºÿ´Qõã]¦ÍSeZ[\nôgOET=%X•ÅK•OWt§^u`4³DÓn	i\0àÉ2T”Ş+À¯PH KìÈ,:C¨€a2ãkI¾0ˆpPøº]GuYõÕ/Å•/´Ğ(–\"#4Şé®eTwd±¹çƒ‘ÓniD\r€WĞ\$ù¢“OHä¢Åñ×l«Î@ª\n€Œ p)4<Î|×\r3«\"“¶Û¥MPc G²ñgBäí4ÅcG[qŠuƒ¼»–ä5#v—‡8K¶œä0¸¯ĞZôhcd\$BŠxÑÌ”!ŞFåÄæ¤TŠ!B~±hòbCO-r¯.-\rL¢^&4p2ê¡ Á<z¶Ò†ñôÁb‚G\nöwQj¢\naÊzW[>ñô|È§ÖuÎıjµ`s5\\—mj¬¤sÂú‰ñww†MÄ?Br¡qãŒvd9©”¥ ÷Ÿ(núUv”X÷´4l\$ƒ`0§LÅ¨²x®é k¡6AÀP\nÀÂ`ê ÚiŠ7ãáÌvÌñ|™wHƒ#½+‚ù|WV  )ğĞ—è‡ş[¡OvG¤4x+va*İbw-Ôã#`{¨DN»@Nşn¥/%\nEÆHA"; break;
		case "ka": $compressed = "%ÌÂ˜)ÂƒRAÒtÄ5B êŠƒ† ÔPt¬2'KÂ¢ª:R>ƒ äÈ5-%A¡(Ä:<ƒPÅSsE,I5AÎâÓdN˜ŠËĞiØ=	  ˆ§2Æi?•ÈcXM­Í\"–)ô–‘ƒÓv‰ÄÄ@\nFC1 Ôl7fT+U	]M²J¬ôHÌæË^¿à©x8´É94¡\$ã“{]&?™OâêÈ:o?LL­‘zT]Qƒª ø™mQ^ÖÅÒdŸª”Q%M_ƒïkØúös­¤`v[Hºn+¸Öe3ñT”Ó‰ÄØ%vÌ,V3Aö±”ûRy“A¥ö›i__WèİÁır)ò òQn¢ÀŒ¼K[¦ƒºªô\nÖ•k3Ã4i“æA¾¯ºDƒ¿oÊ	(1á\"éúAP‹à™8Í3t™=¨Rd‹µ®Vü&Nûpâ-Nâ+·Úú…6\\š6ÎK`š?+ó\n ålä0ˆ©<À­Oûi¹«JnÏ1N\"²Š¥mi.Éi_* êìY11lSF©m¤Ìé,**L½¢+3§d­-©“pŒ«­k¶†&OÛZN¢°ª*­OÉMBNª%Œ&KUÆ#*ÓBƒ§³Ëÿ¦P*W±HÚX›¾4ó\nƒÔÉ\\>ÃË´OJ7õ#§\$ôšWP ò|‡4×“ãI>PR~”²¬Ë?VAUÃj×Éœ\\úX“‘_OŠÒŠ¸ÉLtß¿1ñÒ°ôcé;¤í• VKc¾ÿ„È6#pÊ9Lz0'PUM!#.\"»K\\\rJoU½/C»[©¼¶!\0Ğ9£0z\r è8aĞ^ù\\0Şw­î\rãÎŒ£p^8#˜æ;å# ^*aó¡]éğxŒ!ó˜“ÚmËOTÍk¿NÔÎü˜œ\"®SÍV« £°‰ôo7E«¤ëä)D0ô•ë±:hÄ¢÷ƒ‚ë&5cZs#Á/=ívªÆ„£\"+q#7úe©°–SF¶¬é4¨Z¥M<RtÚ¼”ÔÕ\"/¦İ0£Ì¯)Ml+Ãqö£ôÀó\\â¡8ˆËl”ËJ'£Ï,a2 îû‰NÏóÖè‹ÀğVíÜèğNöë±İÖ¡#2íÑÑî³„;B¦Œ®É½Õ<\\q[óå2™)T~F¦Um8ÃßúÓŒ÷¤„J/sİ;Æì~§\r¥I¸3í¬tØ[‡è¦êSBÂˆL_%±7äôÎÁ‡x‹,¶´FxÑúkfÜÿ-R~§UsfGUØ7–ÚkàºÍZ«‰ÿ>e=1v™I¥TÒh‘ã&OĞwZöŸi@2((”©u„Lñju&á<˜dMÊ¾`Õºµ:OâQ'pOØè·§ôƒß{¢U0’>3«Õû²EELĞêÃ  båŠ@êƒp 1Ä0‡ äCË?h\$Æ5‡0|ÃxnÁ¤3ÆğËòlÕ6%2h¦ b[Œ‡Y¨˜µ\$ƒ›Ë’*B´ğV‹T-6ÀÆ†Àè‘Ysnğ›µâ€EÄ»Ër‰í§®Ağ\rš¡7Ídw…åzç1ˆ¼“Šô—ÉZ¢“X/×ŞVr‚˜oÕæ•°IÖÑÄûd,[êÜv©¡ Èâ¼ØŸ»F%gíLÍÄ2³\"ù7Z\"pÚ,ãöXzsddÄÎÂ@¼Y*ö_ŞX˜tñ2“äøS•…åù'f«ys}¿›özÔƒbŒYŒ1¦8Ç™\"d‹Ò2†TËpd!„:™ÍÙÓgV¤ã˜iB–ˆ”kƒÂiÑLQûr0™C-³ ÈÉÆiÄ*‡¼Ò¼F\\„ÿ¢FêMB/,ÓLµ&’àÚDWğ¹ÒNJ\r‡â~[±ß%\$e\nÍº2ÄØ«c,m±öBÙdì¥•²ÖX£-t¹—3ˆıD'AK\rP¬È‰œVSÜìM•4Ø¦ƒòş™ãñy*UÕW˜ZQ¼’ÓüçD¢’º{CEaó£ÈrZªz“ ÃÓwãH«è•¤–g+f\n¬Ô™ÿªB\r°+5œø“åHU^xD²3-W„O2dÎb.›Õœ wGå<)R¬ÅR\\\$êjg6ÂN´RQÇN		»]†ğšmÁå¦eõ˜Ã®AS&Ñ_4ú×ju6wK¾±U™áX\$İ4=d§.²¼wİ[ºWj¡¡«4;‚°3§Oi ˜uU¦×¬oæşb2À^[OCMÚt9UÛS-¥ôÀ	­cZÚ‚½›1\0¬áBmı?7öÉD0¦‚2ùÅÂ\rÅµA16á\\K³xç&O(yx®ÍS<6v§KgYkúÃ®å!:\"¾œ%Éš™¥ë¶eâCüZÇ ŠÙTÓPù©­Ú[9ê(TÍ¡+CS ­’Õ—ÏâhS¹§°’‹Šrâ·KŒšh‚/;W•\$^ëæ¶jš´LMK1TÅ!«°q&2¿6dÄ(ğ¦-Ë¢`m†­ª‚+/ÚÉÃÁÚvWå\ne9ß¶Ôe'\ræb/£sâGÆº·Wë!”u¡^º0˜¥9lwrğšOj³®}\0ô\n’“×®ÓlùªòÕ5ÿVy.X„`¨Íä¬øÆ˜¡%—şMMƒgD™i<¬Vy¥§Ï;¬®ráš ïyÈ“'Z§õÀˆõ;cÀèYBÔóÏÃ™üĞb|àĞRÁšø[lÄÃá´œ%V¾/?©ÄÜ^¼Eø:9{¶÷.ü&‡s*ÎnU£ÜSm/uQ‡8×:Š¹ÌÀ° ‰ù¸®«9K˜!¥<\\‚RG–Å¢eSÙ¸ĞOJERÚ]4ŞonKz W,®SÚ\rVF·³&Àu\"‚€HŞB÷o»¶›¥´ºtÉüêûq']Ü©Ë§öáø¼?NvD›í¾å-ÛËOÍ­ÓjÂ›ÊÔ®U.Å\\¤H»;H\n	½’Vü`uëÔ‚‡0ÆÅ,h\ráÒïçbÒÊ<î…t‹O^v˜f¦ÔIÄÛ'\$ˆú~ó7¬Ü¸i’d3 ŞI“¶ñ{ÏÃiĞVpëzÿ´tƒŒ–Ë†…×=Ñ>Î¹æ%âÕnÊ„“NSh·ëA †û\0Æ\rb\nf(¥€Ê\0Ç\0ÀÖ|'ğ¡,RL&ğ(lÅ¢¸înúÏ°O´õÀ@@ò‡#¾?l¦­nš³'òñÈ\\íç¾šÄ<¤Ö©^&Mf¸Ïng#ZYÉpåˆVì<Çˆ4ı+~€ ¨\n€‚`_-o-ş°\09LÌÃ„ğ½@=f¸~-¬¾m\nOm,ƒBœ ^-éÃp-\niÓ\n­Îşâ~¶Éª©¤#.Ğ™‚¤oÆŞñã7°ÀğB½¯ÂI¨€‰|€Ëâé/ŠPÚø‹A\nƒĞ¾ğè\$ê.­¯ìef¢èZ†p0ìŒ¨Açº´ƒövcÀÒírCNlhÍ„ô,ÌàCZàˆ\"}¬öàÊf0ÛíÆŠÎÊùhëímÔ½ãğË‰ _LËå`\$ñ‚×iÂ¶’iÔ1‘dîqkJŸl¸Â(âşnqƒk>Ì.<'rĞÇ\\sOîG-ŠíoÎi\rÿê 'ã¾+ªÀÍ/.KØ*ìbı¥ªèNzÌo‚ãbn6É˜6’>¦å ñÅ ©Ò,5î‰+Ô#­ S\"¯ğŠ±¨HN¦™ct6†®VrBÆ0ô>JúIÒóC_.ºçªvò&n%Fâb~çƒˆZ#Zt¯u®Bî&¿rHtÂÔ'\"¦3\rºd°-DÌÜ.3¤ö+®*#ë*hVRrù§\nÇQåÆ’xÑ6&ğö7M'ğSÇ\"6fÏıRÀâÒv‡à‚\r€Îe/´\rÀb\r Ü «Z©ÎTşÎ2ËE@\0Ü´°ƒD&ƒJœQº_R2n¬¸Z&æçñ˜ê°?2e.£~:ä{2ŒÍ4²Öí2jøl!!RZşâ2ÆíŒ³Ï„)ã43xƒ-×òW3]Ëæ×tæï>M3‘,LÔã³‚ìÒìGâÔA!8jÌí0ú’± ÒPàë€ÿ¢¼ÿçµ2ÑU3k\"/ùïüxÒT~Ó¶2³Å=²#'3ÌFÓm&sPşL0KHKPøèÜÇ^¿Ã_îÖÜ²İ8+µL°½ñ¡\"€jiÜ#uã\n©¬¦)Dh1‹ü\"´)Q†ZÔ²ò°…òÚüsLUNiAæ0/Ë)_jx+ÅÄÊcAEphÚ\".«“<sİ<²Ñ±CäùAã\$ò`n‘ÌôN@Sğ4¨â½\0r’WéĞ?jÓ…>Nª6‹‹ï(©Æ¨êR•=S‹6TÄÎç§L³ãE²‰44Â¾t´l¯Ö‹NZ¨‚tF«Ëg6N¨+ÓèˆöÇOÑË;4½PNŸOmÍO¦<tß7CQÕ\rb€¨tl‚òhõ,YgÕR-¹ShO&Z2rıõ@rUP—pìrR½ãÃ-2\$CóU±:Æu@ãLDVbÕ:‡™:ÓÑ(µ43¥Wä?u…?oñ>nŸXçì¶U—K´à‹DÜ´‡nØ0S”¡,ˆ}X”5IæÔ<l‹Í§T“øZµ ÿ¥\\LcR…RZ1DÑDµrñF…RÊmê˜•}RU)uHÕú=|Æ•©^OŒ‡TX‡µõMó[`t7òéaÄÒ;ˆM\\S`–ÇuG\\rßN%S,'`‰LóiM396/5uZ²i?ÖYCV35;duóe´ïd.½\0 Ë\0æ\$f0F¦Z\0ÈûÀà\\&6}h\0Ñh@Åhˆè”Åïi`i ×h)3j6‹‚c/kP%%Û\"GM%,â\$ã5’YeVÜÒfæHSKaVÎiöàºU¹\\¶ëm6Ñ]V`g˜PõM5/T52âiĞÃ‰£K`6Øé÷šŠO’oo_b7-0ˆWì?rvTÎ¬a`AD‚îäV=\\H62¬‘øZ±HáqLò\"S5ˆ)ñ#]µ€4hzÕ\nò³”SÌo·fSĞíõ™sÃù2n1V’s T¤+Á&Ë‹E+Ÿà†”àØk,zmÔCG½‚.æ5¯2ï	\\ğæ(bCN~-„…°Ğ\0ª\nŒ’hZ\"2ßÌ2TÅ6ùò]\$\rrtyË~—D˜ëæİH¢Ui{RÔQ’nk´òN\$Ìæ™xÑÂ9©œÇÀ†êqc	zè9&ã-{Š‘{Ğ¬=0Wâ¶G…cC*AwabV_ø°€§¬© Ó„Q`høŒ¡¬²ú7Ìù	Ù3I²§ç†×8¨'}Ô˜Ü”‡7ÊhÒ=‹h­3¤ˆ~-\$(˜ÂúxÇ*7ëW­…2^N#XsgKø6Åbhß)¿F\$ÒWÇËbsG[SCŒQ©xıNq%ŒÔí+r?tÅ0RwxLì­qæ`X…Â2³Ã†Éó“4XıU4Ğy>ZØRZ±÷T½X®·kÀ\$±Amğ-;g;ìƒÂÕâ( UhŒåÏ/*ó Ô‚÷ñëyÓî´‘ôÒ·nÅ£'Ñbo1êélH4ƒšhz¤öW×î†@ŞÅîğ@°4‚8˜n‰ÑXXL‡Ù´9@"; break;
		case "ko": $compressed = "%ÌÂbÑ\nv£Äêò„‚%Ğ®µ\nqÖ“N©U˜ˆ¡ˆ¥«­ˆ“)ĞˆT2;±db4V:—\0”æB•ÂapØbÒ¡Z;ÊÈÚaØ§›;¨©–O)•‹CˆÈf4†ãÈ(ªs2œ„CÉÀÊs;jGjYJÓ‘iÇRÉAU“\"K”`şâ›H:ÖkˆB†´u®”Y¯s £—ôÅ½¥!al£±/\"’`kíÛ¢äriØ†š&XQ]¨¥Än:ê[##iÍ.Ÿ-(Ì\\T\nR—•ÌO)i®¥ıf„v!‘±¬Ös§;çóz}Q¦K¤ ‹d£©`€Ì'cI¸ÏV»	ËŠ[6KŒñXvEJÌ7\rcpŞ;ÁÒ9\rã’V\"# Â1+@@2\rëxA\0æ:„#Èæ;Â#\"‚L’®jz9 …!\"¼Y”¥âA@p*š¹?+ÙØL%Ib†—¨Í‰^\\ „ñãµgaU©D‚â½½Ä u•ŒÙ<H4Ğ\nŠ§ËÇYº7‡a6á'Ñ0JIÑ`¦ÎS¡ÖÜ7D!`u¯Ó9RO+‘:¸ˆ±e/’TË-‰M4—\$!Ö÷ĞAÚL1“ÛrÖ³õ\0¿µ©I/¢§QnÍ“¬d@E¬P'a8^\"ˆÍsUUŒ`‚2\r¯ªÓ\rÃ±¤AD‘0åŒ#Æ·o¨Î0Ü+Ã#(@;# Ğ7¶`Aq\\Zåª4C(Ì„C@è:˜t…ã½ô6…	B#8^2Á}ÉsC ^'ÁğÛÛO¨Í°¨Ò7Áà^0‡É]=>ÏñêBiNÈd\\ŠâI­dv)áÚH¸‹ÛÇ¶O)f@/¥ì¾Y–“¶uYò6VeQRò”äb.RNÓ®Šê\0PJ2<¥ƒfZ7uq/\0Ós¡ØQ¡Ä%,dy2‚ÄëÜø—pÂ:‘ì0ƒ¨ËDd¹:J•±0¸”äŠ7/®aDËåQP‹ê¯Ñ*u”bâK¿\$Cøı8„®}0LS&¾†\$	ÕY3.k¯#nƒb×–Ğæ1Œ#sâ(‰)T‰”Ï/39nl¿>TRĞzz¸ĞgiRe9åh¾béçú>™Øömş?®xÕ\"“äÖ0c:¸.¾Q•iÔ‡i\0æPmc YMŒfŞıJ> xÑh¨šöpdšcNoüX\0 ˆ³ÎzI¾2eO\0m¡Í®¦»C uH5Ú­@äƒycLp•Áàæ‚Á¤3Â Ë\nÁò3Õ¡0Òİ‚ÚƒEèƒ¢\$¡à:0E¢Æ›iDQC·Pä\\R@íŠX¢*ÓBjJ»UeHì	±‚ o\rğeÚ‡@Cr#YË@37@@xg>¡Ít@åƒg0ò5x2}WeÌ±åSÄ¬ed=‘‹¨-KªS5&]\$…@ĞíCZ4beª\r­ @¯Ön-+ 1Å\0Òê±w/ä½²ø_Aİ~/éTÀ“`€½D`èÅØ(\"Ó‹hpJÇ`„3b§Ø:ÅN8KÉ¢¬r	Qå.eÉ]HõzÊY[ş%a5ÄÒÔÁÑc	AÁà8•Ú‹—Jë]«½x¯5ê½×Êû_²¤´‚æÀØ,K‰±Æd0¶Chpv!µ‚Hq¨¢Ş\rí`:F¶*ØŠ(-,VUàé4&ìš„¨&äÈmúA\$l¤‰UpÓKÀ©Œt4-¥›1ØÂÛ\r!±×%´[ƒ”£¢`0†iÜ²#šå®º<G¤·ñk§¨ˆ0Ñ@@ç½\r-â(„`sN)¨›ä¤\0Õg:  Ÿ“JšÇ`¹G3lv ¢”Ê*iPäÃİ*ƒÇ>Å®5‡\0äO£±á•¬, è!ú\rë2¢ »)4ò9Bìu‰	Ê_#­%rx´±hµCš)Yğí­æ\"ƒ‚á\\hªxµ€îHc\r3¯ AQªÒÚvl2ÚEi-0 aL)b4!™(7\"x‰ÉÀ]8…\$ägF@A–È‘'\$ê9HÄ˜Ş:ÄQÒ¤d™BlFÔ±#ÈñS,Åä™°“„Ÿ‚\nG[\"¾äS 6UzRA+	\$<®7+ìÒ!-º\\h»C‹zƒ€€3!\0Û)åòÃ¶È41Ç„4·¬Ê)²d¬(ğ¦+Ä|Á·QJa®\"öİö>ñY‘8NØ&şŠC°kGP±OèîMÂ(/aÁc¯Ş„„HEÚMÜ¢[I°F\nC&]y0^M0¬\"\$LŠ‘wãœ¾rš*(ìœ÷{{üHùè×ü4È¸bÚû¼ûÖå±¶ÈípŞãÊ%Dc„9‚i(½0ïÈ!­Ë‰¤Sµ`E™Û‚Ô&AI§QpéÔFWOSŒNˆÃÖ{OyqŠXŠ—\":í\n¹9Eó)ƒhí*ºÇJ…?¼wÇxnæE{ÌQ¨' È”iù?x\nMÎ=²ßÖÍ³E¾²Œáƒòú§Ò{3j¼…ô`T!m\\Í6òZM:*ÅÂ>\\DdÇò(°(>]º¸Úä)Qš_Ö„-[«“Ë9ˆa½Ózƒ®\";(\"·¸ê×‘Q£Ü«76&K0““ÀuÀ‚Nåå¨îH-iy>Ùs€(&õûeyªÅÁÙ®Øœ·Ã¦Æ¹û\$‚<×°ô¢ıŞS²wV0ØC×@>”;³ö‚x 7+€(\$†ê{cì¾\$ÄÜ\0DñÙÆ^£>;\$-ú²fˆ'ÙûDîZ'Eèİ¯^æ¹tô1Ê×j¹^5ƒy—	ÎÅk¾C(“Ç·®‡eìëw  óƒ/VŠÙ\\r7£À‰ÁqÄXPæÂ¡¶H@J=,ÍxÔBT\n!„€AˆKHiCÁ…vá•‰Q=Ÿ.\"ı\\eÛÚÿ°KƒÀ¼5`È{ˆËªù4Vn;BAIvÛ•¬ÌĞÈê¤¦ıg¿i\"éøˆåû¯÷ÀJ;§x.kN‡úß`‚|Ï ûÂbü!ı¤ıÏ´uB?b¤hÌÎ¿¡0û¬j.Ê¬\0Ê[(zIB\\ÎerÎÌz)N–¯‰ºÿLöàÃLL…üŞq„ÜÿàÌÌIn\"(B\\’.È°Úéªt¦Š@,FÂ> ¢@Ş4f‰È~Ç(9Ît?gqá\"=AÚ;§\noæiPhM´~.6ÿFß)(=Áb.FKmº5h1°¬¦4¹\0¼åMD2P¯0Ü5nÃ#fËFvıpÈü„“ã!J`Ş4Î8êQ\0g%\$Q.2aNKÌ–1cÜHB\0àFc(GÜ7)¨IQ6¥GA‚bÔM[nŞ‹Ñf‹£’äÚU¤ò@‚\r€ÎB%º\r\0ÚğàŞo Ú-\\ÖŒ8[©ö,vİ­Üp°s‘\\I-ÖÜ-ÜtVÔoÒkAÔÃ70ÊŒ-ÀÙ§ÄTÌÛˆÏõ1ÀÜL{é éÈ&%\r±­·¯Û²ÜoÜ‚.ŸD|ıQ[ÑS‡¶?‰°}§Ş’…63oWÏÌ#CInõ¡Øï#G°Ûöò²-#ıqÙ#í#(%f›±¹É 1© \"jä\"\"’¢lm!2%Ã†Ç'¾Ù…\na:Lä\0*JnÖÇÈ§t¦fi&ĞJ ‡ã2c'ÆA¢)B˜ªk(êrı²A#EO.Y Näkín{£ëæC 2G ß-,—pé-ÃW.w%\rãÑ»n'‘ÈŞP—Q-òÛ0rë%1Ë%oÚÔGğk®âKó0ŒÃ:D\"i³2\rŞB\"ã°b#A66§‚:'×!Ro4ˆNòèŒ'Ø}ÓRî1û!3a‘÷¢6p-,„¶8ƒ—1órÕRşæ¤7ó†€`\$_(Sz~Gèïğ5r,/s¡M±6óZI)É:å\$R+;i sLÿ7“º~eLöÓ\0†JNpçÓÄ×SÚË2Î=ópNsQªdö§%“š³Ôj/¯\n–d2¸àÊ`„7ÂÜEÏñ”FŠAFğÏ•@t\n“ô%A,Xñ(›AÑj©ë…@òp\"ÊMÇ#¬¥7Dò×6SãDÏ#Eï.môXÑT]8[Ft<	ÈK°‘1£xöd\nm9:“ã?OhLsÁ“\råH´˜ÁS#/RX@C*z“O6Ğ8Kæ<­Î4¿'¡ØçÍ2jïø‹Mx8ŠS;æD=Äb?b	2é±LœéJã®v ´MNN¡aN«éO3P²°ªR\naÅ †ÀØlZ¸ Ö\n‚Z¦îo%´£¨2£`ÒÈÜ[¢VÊ†[H4Äk‡€ª\n€Œ pˆ©Z…¤%u\"Qb\"öú#'/b‚6ñ†H‚Í,ÕCL­Jv.\">rDê†x:â\nS*šÑ'•¢Ëšr‡ #][˜õ»jd!ş§¢Â'1¿LA\0Á2ÔKí^ÏèF£;\n)ª)\"¡2^¡Nq†’qá&7ádÇŒ6p‡^hQğ‰äÜ/õ‰aÃe0Âú!Ö3,PògU\0HqXÖ=ñëIé:ˆ\$h“àì[T&A Ş	X.³AÖE*a×/¶4*Œ½ÁdqPU¤Ñ€tÂ‹\$¡iƒ[iDü\"\$=ƒGAd?4Ô.\"f?NXJÌ½…:Ó>ßf§ËjRü¼¶(§,Lx€æÁ-;ñ•NF6&Õ	÷Oóôxa\\¯¢’vâ¤Jg<ÓG\$üøÒM`"; break;
		case "lt": $compressed = "%ÌÂ˜(œe8NÇ“Y¼@ÄWšÌ¦Ã¡¤@f0šM†ñp(ša5œÍ&Ó	°ês‹Æcb!äÈi”DS™\n:F•eã)”Îz˜¦óQ†: #!˜Ğj6 ¢±„ät7Ö\rLU˜‚+	4‚Š†“YÊ2?ÎF“9¤İ%A˜‰{0€Øe7\"fšät¤e2Lô8¨)ˆ®³1T'œ):çuˆbT7ĞQdŞu!FQºpµ£Sã,¢° :œ07ªñ¢a^0˜®ñÒN(æa:™ë6ª‡o¹İˆ\r'*ó2sŠˆX*FÄB‚·»ı×'‡Wä±‘cY¤éĞùÆã=Š×y°’ä¦#pdİ‚Š¦ã^xînNG+Ttˆ0ŠtÎ>\r+:¬ Hàµ9cºÔ2#¢sŞ7»­cD¼:\r‹š*7/Šêh›§)B| 9\nŠŠcZ2b£J2?ğ„â\rˆÌd‚Šƒ*C\0 ¢ ì2C,·&Ü5Ç¨(2ãl”µ¨¯\n‚2¤õ#­h*ª««*\"â)Ç£„b—Ãz_\"¨r°Ü®`ô¹B„Â4C«ÈÂŠ	Ò°;\$ğt÷>¼‰â ŒƒjÜı%ƒ|ÏA£œÆ1´©ÉL¥9³ƒ»¼42ğhÃ'PŒ&åV49c0z\r è8aĞ^ö\\0Ñ´xä-C8^¼ğ}\\9xDšÃjÔÎ-Ã2Ô’\"£xÜã|ˆ#£Î5¹#\$â¼I¢”Üí —0ët¥Xäğ/ìà®ëÊ&ãWËÂ\"Ã²2=,:¨©C\"0±Kˆ®«D\"\nŒ“ª3\"8Æ4¶#8î2ö;ÊãÂ¡\rƒ‚÷ \r0x%Ê«Ä³ ¢êÓ‰#pÆåÎC¤p2£ª(`É0Ê\\·;\n#OÃXÇ>\rù¨ÎåŒôÔøö‰#+†°­,9`+ Ó‚I\$Ø¹I:`Ã”d	‰¼¸È2-³Ê²i\"¦\rƒc`Ù3ƒ˜Æ0Ï¢&5d Ü6àT\0004°#“¶/ópê¬8÷tİsš»;`^öä\"Ü0Ñ.<æ:ªıHÇÕ¯\0‰ĞÎ!.”uRãÛ=\r-î¶ZŒòşSƒ%êş ¢œ…ã0è[»‰#l«®\"*CëÈ_Ø®Ù•şLÇÃÙ÷Ü•Í'°© @6¤ğmej9jäüqËö07ÄG_˜sÁ\robØì+şÄÌ”è‰±.ğ0£ò[Ü\$‚Ï¸2‡‚ô‰ŞhÀè\$nE–3XÎğÌƒb\\Ğ‘(€ÎaB o!Ä7“Qª›S¡™¡`Ş[a°\\ĞøæÀèÇ”pnfá”0RGBRõ%§àÎˆŒäR!Äˆä%Æ¢GB¡š>„¡mBN[ƒ8 Q‘Dı+\0Çœ¢VFeZ«ur®Õê¿X!İa¬Rx±ÖJË\rÀ¼øõ»\"Á>‘®Lò@¤`iZ(j°Ä¢(¢PÉ\"û»\r ¸<º}òØCå½†Â< ”‚ÎBK@ü‡€àpÌ¤jÑ Gåt¯òÀXK:H€ä²–dƒğ†H-Gª»=PQ+EPÆM9\$\"G	² å”—†©Ğ„£ÒÈ[ñ^vX1/S’D!²D­L†93N¦roFÔ¬ÆCf/GKD\$!‰áSš×\nR° gf™#`ÙË‘tUsAÒèÉu'Œ4—†î‡ç*>J©Ğ(€ ˆ(ê\$N€ šEpq<ÑÀ¯óBhÃ9€AÈ2“´IHØw—\$%:xàE0O‘yµÇBhÄi?Kb-B§øšË`7n«„³c!Ü×;7Ş[Ìû¡ÔIÈT+Sj‘ä'@€!…0¤©é-ğŒ'KPË…D® ‹­¶£U™Š\$%T#\"®tèV8f(ÆW¹´H‰!&%İÊ&ÄlS¢-e%í:Ô„L%\"%ä¾TÄNtˆy2ä±Ê u*^&Á®%,8‡SJƒC1ü\r±ÊC)\nÆ~T†´×š‚GB‚0&æR„ğ¦,‚r/ ×6a|“åMá/¶’†² şb¬¶w ÖĞİƒ;ËjÏ¿:í·…UĞü’6±\0b-—‘Å‘sFÑ° ÁR—Øs„õ”ÁŞ\"÷(‚%óômQjI„då–§(y‰y¤IXÚKyy:F)õã|ÙC*“Š±ƒ[LX K4Õ?˜ñb\$Æütƒcy ×ø:N„nğH—9(dğ]–ÜDçx¯ÂÈÅ2l¬Dˆ¡M‰p<¸•Äa‰è©…ê¼µ[Ôè˜ÒwçùÜ:0Ãœ‰A	-íˆ¼ÆtòNì\"ËªÈ»œîÀpkvƒBçdîùĞoSÎÔÂV (KˆK-ÈG\$‚Â¢Ñx=¯¹0CPÂ ¤Ş”´º˜e\"İ{É£ÇªPØã„dËuF±\\¸¿M–™Š²1q	‰»´´š<zÑM/yì`3şh×­À7¬J…4\rÉn ®å—€æªñÍŠ{7;ÒHGHı¢Á§d1”6Ê£0\$a¯íŠtƒs«-pÓ\r¥]ğ·s§1Ï‘bİÀ		'CPTF“K!J,‚6L¡GPğ¡ÄAº÷–eĞx«d†›œ´\0gG#<Å°ı#bÃÅõq^-u{Šıñ¾¥K#9üäóDgJü08ÌP¤wPßÖÚ¢NF¬=íøiX+G€ …@¨BH– hYoHp{•,%ÎcãEó\$å£±à^Rób!Í‘ˆL{¯r2bÌù8äzIÕYzDµ\0Û@éÒ!3c=èà{óğ\"¿ÁÙßDŠ	î'gK‘Ÿä;O6çcÊøYKáÊ\n«ófHÊê4Ñağµt:ùNe÷µô>KÒ{-İ}×jv?Á{â±ş¶Ò…wâ†¿QŠ§Æ×ÍÉŸÀîßÉQ\"¸KÃÎhšà(œ¤éöËŸŞ¯nfxøŞ‰‡C’`£ÿ‘ÁG3ü?• \nßH”‘§Z¿ÀÄğ‚,4§A§r„n]Ğ+ÂÈ²®Ì. ’ç¤°kh§.sÆÂ, £„ÈÆƒÎC1:Ï/P9İ°J}Å,éğDŞ¢ôØ¥XÚBòú`_á.U1;ğe­Íˆ.pLÇ­‚ ¦Ú,ˆb ¢ş,ƒv§vU‰6èšØ¦Òv£¢ƒø-b8c^¬\$£Â; ädHFğ¿äH3âÈ¤HÈğš\rpŸşà,H!0v\"£h\rÎøpeÀ‚É,DšÀÚ¦àŞ\$ÀÚ„0É\$šP0\"â§^‘äpÎ¬â.eXÏc»¬èÑ±3)½/ñ@wDÏ vñNĞñEñJ\ngĞ\$fÓÓ1fUp€{a0tñ ÿoœrí\"y+ô÷±†ôÏW±~õ/‘£ïšùéIf\"ª`”`”^Ï&ô¢ŒñNìÒéÉ 7®65î<ñ\"EÏLL¯põ\n1˜¸qæw‡¿NáÄ˜nãˆ\"®%%âhLt5çì‰Ü\"ÃN!\"*@Â¾\rè”oŒÒ´ç\nÇ\"&\$’BÖN²3¤.(©Òàğğ£ˆĞ„ä«=\0b~(&Ä51ô]é\"Í_%û\$ğP0öåâÖÊ#’µLt\"\râİç°P£«)èó±nıÒša\n÷pDÑ-`­ä<¢!‹«*\r7!\\zR¿rÅ,‘ùJ1‚ù²+Á-ÎlOEˆ´Ç~@F@eâã+¯œ´Å\ns#¨>1¹ñÛÒÂ»‘1½)QK0s*Ï tÏ2\"æšiàÔ<\$eĞª¥î:2à9(ˆ>“,ÿğ]3%1S>@3ëM&Öe¤ÎHJ7,<KÄe0‚’ós¯R#³3(d…4Ò²Ã«Ü:\"ÆAñj\$²Â«3e-0‚£ƒ!Æ[8‡À+î@ä@Ö3*öBz?\0ÉfTBŠo;S¸“ó¾S\"(«sÈä ÊäsÎŸbğ¢NL/SÉj¢S´åni+ñÜıÀ¨æn[ÒÌ«4L3t{¤ñ@òß´åjn}/rÇ+ÄÄ*Î¤LĞ>,kDÇCgŠÍòY7ÇP³44L¦A1ü\0Ò¹#.3,Ç¼Í“6Å¦\"^gÚc#A5#n¿¥Ì7lù=G­&Äˆ¥H4uT‹1/—\n‚ÍGS\"#hÅGn3J@	ÆoJ4o'ÑíOñ³L9ïKÑLXb:eÌ\r€Vº Ó>¼TŠ¸Êz}äİEè|;ÂnÁçà9\näÀª\n€Œ p‚èî¶€Î#±¬Ó\",°(ÎóL­0\"Ï¶Ë˜ñu,üõ\$\"  â ‡„ªUd\0iB-'pp  ›O`Ìç`¤#åÀ9eôl€œ-Bæ0%9N*8#—	ÁBv¡3\$@ê>WÅô9Å¬èÔMË0ÚŒZÃ–T\$ZUO\"NM\$šAíáäÄ‚+† ôhD{°}„ê ì¤ô<ö´<Ólı]0¢›ÌÀøğ{p¢ŠB–äúLª1^MÌü\nˆ\$@Ã4Hóä?\0ŞMFäİµòŞÕÔ:æ\r)ÃxkABkTØ¥HŞ\"ÖJ›‹Ä+¦ğI¦sæïÍè# ç]¢PConîŞ Æ ëàŸaÅ\\³rbÊÚ`‚-ècgÅ\0TB`rà©^FPõ^õ0ËL¨¬ŞĞÍO6ŸSF_aª¦>.|?@îßf5ª,‚ãKN„1ƒ0œÍC=€ä"; break;
		case "lv": $compressed = "%ÌÂ˜(œe4Œ†S³sL¦Èq‘ˆ“:ÆI°ê : †S‘ÚHaˆÑÃa„@m0šÎf“l:ZiˆBf©3”AÄ€J§2¦WˆŒ¦Y”àé”ˆCˆÈf4†ãÈ(™:éèT|èi8AEhà€©2ÌÄqÈÙ1šMĞã¡Ì~\n7œ,Eêm\"N‡S8õŒ'aĞÂb:Ç¥%#)“£‹D˜e‚ÅÉˆ0Fã!ÖSe6Òu6šY¨Ã–˜¬B*„ß•ËæuÀ¢™„Ï¹¾q8Ü„dênÊNV›ß7UÏèy\\|½òAĞ‰´Ñ©¬Âm7öù›ÓHDÇ¤Îz+a°Şd0×¼pc)ë@¦\0Öb†)Vü%,KÆ#ĞÊÈŒ¬PÄ0š\\8#Ş»¥\"Hô˜/CxÔ°@Hª>77ğÀà–·¯û`‰\rªæ£%ˆ‚˜™¾jƒˆó\r*yxµAC«bï„	ºdµ#Ö¥ ¢şÁ P¨bc\\*…Ê7£(èÁ6Î\"œ‹¦\"H“0H*¿/,HpÔ‚ŠÌ7(È0dÑ¡ğ ƒHĞ¢H‚`7-BÈ6¯I\$!	B²æ‰«(@1?«œä6.!`@%Ã@ä2ŒÁèD4ƒ à9‡Ax^;ÕpÃCÑ#\\ÀŒáxÊ7ğÀæ9ìÈ„J|;#ƒ’5¢#pÌÀ¦¤\nòÛ\"\rê:xÂC£ÒI¢ˆÅ?\\á¢²¢2ùC¨Ö:@×H&£‹ÙVŒ²ÌÂ<ÑÃ÷Ì‚<ÌX%.zr“¦Kè!XĞ<]!-A(ÉI£‹è‡bèÓ‰áğ,¯`28¨´ ¢\\¹[¬iìö:¬6H×OË£v'\rò°ê9´(pAmJyW	ßİº³®)S5Ùí¼ö3Óã:¢İêeºö=ÃPÊ1\rn–lñKÈp%®« ü³Ğ®¼P­Jıƒ\n‘»,ğÌ„ÄC,nvüŠë\$à^Í¸@öÂ’¤î)Š\"e2“o*6+œ4C›–î¹·}õyÜSÇ-PôAy\\ãDÈ:ßøî9óÄœË:±ËŠ	ÒÌ¸úã*Bs„5?—nôç£ZŠ‚ŠÒL— æ>«D4chàÀàÂ*eãç(,<“\r##wz¸Ox„âuÊŸP\n†—æhÍ9aSìXäè=»ØåÃ6­®”üc˜|!öPÒ3ºC/ÜFVLd‚IÁ—SôÀ‚o\0{ß€¯|2‡€è­É›õFg)Ã0RÔúÿ@ÈØù©3úãœrckd°\0¦ê—ˆ@kj9AsÂÃihğ¾©`ä‘H‘š4‹†rô‰ “e	‡¨€Ü z30†˜T(Ol,%ğ¸ÂSa¡¡CÜ»‘3]áì?KÅÌ‹Ä6)¢BdÑ,°B˜VCâ˜“…ñY!E†#Ì8‹Àº0	8|¡#AŒÑ½F—LJBTfğ¤9“QWˆˆziEï\"‚	‰„N!°Ï)”K‰Ñí,(Œ(hŒIÒÄ\r,Ü‹ÅÒ ôZ›Sª}Pª5J©ÕJ«Uª¾S«%h­•ÃÒ2Eú¬\0|Œê\"¯ì”…2âV‚E#„ÈˆÃu(ôf@sSFÑÇµ¿%±Ï%Èà§ºbJWó\$€¶-§3\"jH[	m±ñN<¨¤TÊ¡U*Àî«•J—ÁÉZ«um €i˜«ù—Œ¦låDiyı’ôØg‘’š&êXüO\">oQLy\"Nù‘ôºXLôÍ™êIF6#ÎQQ ˆ—ºÌ°mA-ÅØç…&½8Bñ•p'ùŞ¤M‰ñF8NDÉ9ÍA”EH±²GDÊAÚÀn\"@\$\"oéj9^a†‰£¦QmVF\0€0S;ê’6ÆÄ”Âu\"…Ìâ.æîÖg‘ZÌ‘”1H€™bRAâÙFàñ¦â\\CDr’¼¶ÎÕ1]TºqÏ™½—Ó,tÃJš<ÖQc‚?LÜ¤]<ÖÎÔ`ÎDS\nAŞäÙV£ã0q!,°åebÜfäH7õ>BCLÍ6òœ(\"bLÖi77v;#Ù@Iz”¢úeW@A&áÌb#%Dä™E]1:ÔÁ¸Wzc­_”´TGÑ\$ˆÔ6 cÌ‘C{ø®¡<)…J-JQ´½ÌÒø\$0ÂR\\rÅôùn×š\$&<@ßü„P\n¤\"ø 1€Ÿ¨f~íYgMõyZ1TÔŠ,F#ÑÁ²:GÉ	#\$¤\"fMdå^¼”ŒA\0§ïUtİ£2,jÓ!=œ(¡¯§\$¸]c‹ªó÷º›|&ÆTÃUüÎğÈ(GmÆÄğàîá1á¸†íŸBbêÖ	Î\$L3›×@3ùã\$‰LRÆ(†¡´Ñyâ•k•An¦é´êƒ!ñBĞMçÊ×ºD—A®fü½wªS±j\nÌ¸Ã,dÁH*ğ0Ò<‰C,¸á\$&fÙ§ûjå^¬õ¥7_†°gDKlmŸ2Ù§ÊÍ/%#‚K^r\"ì™C6\"\r>¥[t÷ê#Dz¯3¥ÌGò\nÃŸ‚ Óék]8ŞÌè1F	\n“BD73\nkô‚…M¾~BHn\rê†d4M¬Fú±Í¯²ôBÉ“3OaØ±kÆ1¹8_uyç“J­ÍÙu\"øG)Sw@ø˜cHá\rO˜¤ùÈkJF3ß®]V^ŸDèÜG‰˜(ÆCÎjG\"†ÔrÄRŠ®ú Å Œ³ãp,ìô„=\"3tÍOaP*†'aÁx‘DW:„Ûæ¹-m cñ{q\rkLP•&(jÏÃ5\\|Ûø¯¡û—q*Z —Õ5(uÜ5b”ç—Ø×	û\r¨\"æùuóæe_›`‡ÎäÆÇ	ä›”ôZHòÂÏ)¬õ–Ô’Ó'uÀ\ripöšÒRÅ1ïòrÂFéˆ•ò<Êa’.'|İyş‡¯ú]×æHè|¶KIå¡K‘òîÙÈ(AºP‡SiH_ß(D9À˜'ú¿gî‡\$UÕ_ˆº¨H&f„Mò(ä*¬‚ş¬†pÅğ÷ïÄ#,|^à‚êf€\"@¤oFÚüC`k@¤\\§(xBÛîühÀ¬\"êJSígF4C83ÊøÇÄnD4t†­B./<On\"Û0wÏ:\r'¿JjĞÄïno,ÁÛĞ˜öÂQ\n2”\rZìĞ§	pª),ÌºŒéMÀ2¦@Ñædf‚0jíÆgFx>œFBş8£ğ\"‡(LÔg\$¨ÏãÁVwlİÇy\r*zyÎ4)¢^rbÎC±qĞÄTäö\r¤éÀĞãè#ÀÚ«@m¥ÒÎ‹uÀ~ƒXbÇê=ç,NÄÄPÔ0\ngPÓğÄ¿âè²,ß	ñVAÑ[\nÇ¡\r:ÕQiĞ¤™§³	£å	çì¢Ä%Ì¶àÉ\n`§ï0s¦Ü¦:4Mf\rçhvÉ# ÂôÏl\"U¯>Ö‡jlÚ!1±Qõ,õq‰qÁÑÉ1²ö±Î÷8‚ÌšÉå\"fÃÊhz%ÑQ0¦ÉÌ¡BúÊ‘äó2£r{q‰	à˜º‘­kÔµ2«\"*F4Sàô3*\$ÒBfÂZ]Fm\"¦PY.AEÂFï lO!‘ú]îNê|áç\$ó.ÏnÎº„wrsˆ&ár}ãç(.’1nä¥³)%Î_§@x(œö2‰r Î~\\Ğ	2­!Í]/NsŠ¾xHêì’»,2¢†#ˆXìÒOHÊ®tØ~è¤qÃ¸A‘¥±Ä#ò§\nq§²ó*êÆ®²ğ]2‘!ğ¦×RÀÇtšA1öp±¨3¥Út‡,³\rÆ‰1’ÈìÂç0g@O†\"@ô^Æw¤”)Q€BÒ—0Ë‡4àÊ%3LwóR¾_cÅ4íY)“ZIbÔcåO50w7Âs\nò”åq\rs)8“Hnè)ìoE(VåÀC@à:%.p®u9â!:'ĞƒI:ñ;9ÀÑ:–:æçÀÈ% ƒ<nè´è@¨éDÓ8'>gî¿S‡bS?‹>²¸ìÍI6°C>“s!ã+@Æ8ú°W,äÔ±¢ÈÕ(¢RMnÓB3f‚t,M´1@3Š8©Â]ge21Ã„ø°†PObÿñ¤2ïg†2üWo?EÇîöïÖ‚gF¯+;24vkcì/b0k`ßèˆÑï+8Ï3Fró¨”sQç°†t¤õéN÷\")W¥Ì#çv\0ëÆ\\7à†KàØ\0V.b&uD¬‰Ãzå÷\0Ê_\"ªh\n ¨ÀZPÆã`<ä:xÇ4\"\\ğïJÕÂ0ÅæñoQ“P”QÓîáîì6ŠîL´®s€3Œ®ÅÂ\nSğ`4‹SsmwLóIV(BöàOTÅæä:\"eËIZÓPkVÌlJ2\"C\0ˆ4ükGzWc¯#¨0ì0©\"…ÍQõ–©\rMƒ-R¦ó†ˆ5«?®BQSZĞ¶,å>5·Z\" w-@šiÃBo2…Ú0Á&MñD1föÂ\$ã2R#âtÜdša+ ¸d¼?/È5L&,ÒÎÕÈàÔŠÑ\"B`ëäö2Bï\\Ã”7-Ó4d©¬ü²0Ğ@@/5ğÖ1câJ?u²;Q^}o:\\ÀçÅDfŒÆÄ{\$I¦k@œ\"à"; break;
		case "ms": $compressed = "%ÌÂ˜(šu0ã	¤Ö 3CM‚9†*lŠpÓÔB\$ 6˜Mg3I´êmL&ã8€Èi1a‡#\\¬@a2M†@€Js!FHÑó¡¦s;MGS\$dX\nFC1 Ôl7AD©‘¤æ 8LŒæs¬0A7Nl~\n¶\r ¢¡¦pa§ˆÀ(ªbA­‡S\\Ôİt»Z°*ôfÑj¢ÑäSiÂË*4ˆ\rfZõÚe;˜fÖS¦',Ê[\rf“vfôd¾5†˜ÉNJp•Æ¶óiÉºa6˜¬²Ó®\0ÑºÊï&Ò\r2§#©Ìİ*ƒL;¼9Bîm§–Ã(eò•MÆ³q¼ï¾éœç(ÉaÀÌ²ãy–¾ö¡Nhà8>hSp9c»æ¦·IÚ(ô7éÚz9¡#«~à¸i²~¡#êJ—	Ã{‚ù®ƒ5§­ê@ò#C£–<-dL¹ŠIXÎš®Ì82ÄN‹İ-¬ (©ÚTÃ‰Îğ°¥‹\"Ì%¾áv6!ìlš§mòr:<¢`Ş–¹Œ /LÍË8È6µ›øÿ!c|:Àp*n1ŒoòH–&ésîü¿c¸Ò:\rxê…Ikd…\0x¼\rÊ3¡Ğ:ƒ€æáxïO…ÉÄØ7:asæ3…é_ÑcÈ„Iø|6¾oÛX3>i\nŠ7Áà^0‡ÈÈ 4®QKï!Œ-Âh›-® ÖÒKóŒ¼¯iÕ¤-vSr\$ºIC:B¼LÖ¥ˆ(J2òé7=Óu¿ÀP–7Ê¸Ö ·›>Ã‰i’çˆ48Ş	Ö\")'Hl‡b\r.8Œá¤’Ä‹RH¬¸Ãˆq˜—Åh`Z¬Â›ª²WØêê0âBqy­ÀÜ½%‰³¤‘¬éæ\$¸/#}&©ë^¾,ã“Æß\nbˆ˜8I¨’9,:ÿleÑ¾-Xú|&Í¤/\n\0ë(§®­id°åK™c:’´\r)Píbé“ĞíÌˆÆ-£KBg ä:B*G½o‚ej6°ˆ!#Zè8a:~:¨UYRVƒ|›DÚó_XÏ&9‡Âx3\r+%%ÎÉò¾ÖuOª¼ü\rßù„ğÅØõAiÇŒ£Ã¤7\$•àæÚßÚæ6EË:Ò¼?MêZ7ŒÃ2åR#3#5\"¡ˆ¨éÊp³\0ë¤K¦1¸»T¥/Ånj#¥¨ª/F¤wÈÀa;2œ§iC˜¼]Õõ_A›Jˆ™t2ôJˆËÛ1„„ÍÆõÚ4åŒô0Ö›C’,-ì’½ö¤o!¦QàH©5*¥ÔÊ›Sª|;ª.©¢§U!¸†ExBCJ¼V\nÌ™C¦H]CÄ\$€€é!\$¤;ğ`Ï2¾§®ÎK‘J	q„@8@— dE[	PË@\\£”‚’RŠYL)¥8§•¢ƒ\n˜9*…Tï]ûÁ†ŠÅĞra@ h™şøBC×Øg©`Ã>jÃZ¼\"¦øıD86•	qvYá¤3hØajìß( ØDÉ‹âJà9õĞC1ÒD:§„ôƒ©\r‰}Ö(%	\$Â?aICàÜQIÓÃ1İœ&baÈÚ˜à€(€ JQ° üÉç\"\$TD(Ï…Å„vÆ‘o\\°'gØl›©Ÿ43hÉòbLä³5‘³±ğ¡@Ñ%Îš¶+ï0Ü'“do”\"¶\rÑtµ „«\0w\r¤1“ÔØÔ¼—ì0PËdA2)… =|ö‹æÙ‚V—%Xb>sDı%ƒ2Nß±pIfqÊfd‘VÁŸv!‰†™šLº'<îx²XRBğQ[	9èl­âğJÌ„ÛŠ“Kø	Õ\\&ÆÍ?À@azn~5C§HHÂYÿ6€(ûE@ Â˜Tˆp=ãü‰¢úıkç¥º—µHjAĞç\$¸ËkÊ1KĞ2Ğæ¶B×ùX•£MøLP¤«§UÔÌ„`©3ÑQ·NÖm*’Â‘‰\\R,µì›§°Îƒô'rpğœ¨P*[kmÂ E	Ş°D”f—¡'¸Ğ0°¢7b)Ç_¬¹˜H¶±MÈTœ+bsŸ©Tu_æ:o„Í“t¸AQÛBLçìÀ’­¯;Õ%,§è¨dg©<XI]©ßjNHi/F”4O†±[R¾µùÁ&¢ØÚ£e\noƒ‡å#X•Î±·E¡R\nœC'àéÜÚ@êfP¤Êœs6g“ôÆú\r!¦\0Š†œI‹°™•m`À è¤ü8W…mj†Â4GihEĞé¸Å‹‘0&/'•t¨ıK—”™5\nßù©¤ş{¬…´o§:û5ædÍ¾\n´•–VDp¹\$†é0c¡_ÇÈğgX|Í´ÿÏä‘§‘ìÉ¹jÈ•œ“Ğ×jÌÌFL6hÔ‘	—zT5€©˜L“É¥ ·kF¾ İ¨N«xÎÇMAåEŞ²‰¾MY\"ˆ@PFW\$&¶,wƒ‹N<¡D:0óQ:‡Ìd¾kÈ’XFQ­³-e¨8ìPä@Rîàƒl®ƒW€VÄØÛ\"—‚^NÉ+\$D­F®í¾WåPj¥êaY‰*¨ òGt!Hïjvè Ú»Œ˜‡-Ë¿	şİa¹êğÔ™VŞFdƒ› C¬–tÔúdıX*Bˆg\"6L—Òjh}Q›âµ¡Ù;NR9ĞB†…>bà”ÔÎ#ÈÁéÉ‰~kªp hVÏ3\"cºC×˜L½4+ßˆXj×BfP„7…»\\â1/7ä6Ï¸e:ÂØ%ít9š³ZFzømqñk\0ããÍóŸaÀ8\röü‹Ü¤Ñ#=ÀØöÉ\"pˆII01Ÿ­beÒC¥ì\$¹ó|	RÃ™o;ĞrNA2¡ÖG”‡)\"ã¬¢‹m);få¦AïŞN7{+¥?zRÎ9óPa ğdO–LİÔFÆçÁWDZT›YÑ²_ş³€®àÏ|^ğKÍ)5•d0ß¿‰„~7b&\roë|ß±óÃOzq9‹¿şéò¸gã‹>w}ÏÕöpâùÛ#6Ê‘øôİ¼IºW>ŞbØµMNÒ+\\üÎ –ÒZ5‚Zü¯Âõ%åM%¯Øûo^K’%šĞÉVED(Ñ&v{„,3ã*2æŞEğ¿Ë,%¬R%5’)0‚lëbğ‘%ê7ğ@OÏ¾¨,”)CL›¤0d`ï‚uHø0à©‡´»m.Š‚/ÀşE“	pù,\r\nğ©Ï\0‹ÌQ,ÎbFè(©×ĞùmXn°Ï¯å\rpÌşşıÍƒfÎní~IpànÃÊ âvâğÜ&˜\0à×§ò2gb-¤f9ä˜\$Š®ärOìuÑNj\rĞ!Áâ2Ğ)`\\¢ç¬.Ê†O\" bç\"Á£`Z%î+À@\nC¢dğ˜n//àš:‘sÏİ­c\n° Ğ% Ö&´âÑbâ¶õqtî®/Løñ<êBòõq’!PPÜ\r(­,¬â¾&*4ƒä@l¨#1»êM,¸rçŸ\$\"h\n£L¶ÓD1Ş•jÍ:Ö­Qoµ\r/Ó k OãÔQ;…¦I’-M\" šE†çãÊÖ¨(‚Q+r\nØ\$!ĞŞI²C±ªeL¼Ê‘\$m£ç„~<D¸ÈÅÜÂÀŞpçÂ‹	f0åÜ?HöhG®?D¨:Šªâd(®Õ¢PïÍã\0	„d\\\r€Vbåğl!oßI~4ĞI\0ÂC‹&3æêOÑI‰‘\$T\n ¨ÀZ2İÎ&üDoi¾M‹°7Ï\n\"kğ!î\nÜ¦yn 8¤20ì8Åk£+O¢2eF-CZôJÔ€pJLfìKÂq‘\0#r\$JZ+¦¬­ı('±(ƒs	õ¦@jNË.ïÇyoĞïs_¤(zshî2;Ó5À\ràà3ÂNîÎâEF\\yÃrc*¼¯ÒÈ8h\0ŠeæÜ¾kª\nÛ#\"W:¯Zf“®\0ŒR@Ê<.&@¬“@ê¹@š,S8CÁ\"íÒ;)'B¼ÜÄ!Âç=3V&¢\nXsd9ëÊÁëû9‰ÎôC»+Ã#g¦@ŞÃ¦ìñ<3PYÔoü?C„o’ö"; break;
		case "nl": $compressed = "%ÌÂ˜(n6›ÌæSa¤ÔkŒ§3¡„Üd¢©ÀØo0™¦áp(ša<M§SldŞe…›1£tF'‹œÌç#y¼éNb)Ì…%!MâÑƒq¤ÊtBÎÆø¼K%FC1 Ôl7ADs)ˆäu4šÌ§)Ñ–Df4ÓXj»\\Š2y8DÁEs->8 4_F[QÈ~\n7œ&{ôÙc¾Íb±#a²¬\n¤íf°QR_S˜Hò1(Õ—*ÍÕ\nmúm0˜ÍL\\`ß-‘`ã& €ÃŒÆÎ™Ï.O8æQh7'—5Ò®¶¹¶håj7sy[ş„Ö¦l…ÕeÆ]‡µÏ­gxtˆå¢*oñöK5£9‰v.ÆcyÔè’ˆ‰›xâ#j£ÜŠ£«VÀ/Ã»bÙéèä¦)Ïû ú­!\0bÎ¾ğ®Ã(ğšjpæ(ƒš¥\"é²(ßªzİ2«*Ñ@#¢X4 Ô23¬\"(Ì.#Ò÷ª-¤7 ¢rë3‹#n§±C(Àn0æ<Á(Ú\nk[¤9Bë:Òµcs/Šğxé±2°1@€P‚‹\r¨bDìˆHhÔ»|õ;ƒk94ĞAJ‚¥ã:,3¥Ê€ÉN’Ğ@=QTDÙMğÈàÂÀ=ã0z6c£’áxïY…É\r7-as3…é^á¸°Œ&„J(}<º‹‹ø96\r Êã|’¬Š’F¡¸Ì°Æ=îË<ª ƒ¢Ïm£¬Èø·®å€ã;\"²œ;·ÈµÖÑ	Êpëx\r(ÔØß­•î¸¼Á*01(Ğ\"8*ô%èü¾*/°†ÛÏ-]ù;?Ãx@7%“Ë7óqKŒ0œ’¤@P—B4måŒôlÑI{°ÄLc)±6ãD ŒÈúò‹³*òëÈ#Z(2Ù5;fÖ\\Ê·c,‚n`¦(‰”Hà2Ss¡´C{œîJôÄ	x×›²)¶RõNö\rCÓÑn`6¼çµ{‹`\nC-@Ñ\n	àÆ·\\ËÔÂ8©‚ˆ²Xè‚‰#há­mŠ<sc–}o7ˆfÙ¾ÇÁÁ P×–(»àë¥ÔÖ3ßI«’ì#Í¡i\$½¨æbcrà3ñ½ø}¨)ªŠ’ï#\nÔ6y‹B ÄëG¥ÓDQ\$Mæ\rèb¸¤¢b;#eÄ5(”ğè,jK O#d÷ º]3øÿ)Î—NœÙŒdRxD£f5«Üˆ—póˆÂ·\\§ü…CÈcûYÏøî?PÉ\0X7À…—²ğP8Ò0ˆ\$M€unL9ó|”ö\$¡Qíæ•^Ã³`\0€ ¨U©TD§¹RªpĞªUZ­UêÅY‡uk•ÀrWAÉ^+àÈU	˜i*‹EôÔmÊ\$¡Ux%¤JFÊ-m«ÈC`»^kÀîøŒ¹'A\ny7''ƒ”t\$‘5TUT«	üSVJÑ[(x·Cr½Dk^1I•ŠğÜÉKÄŒ·”³±O!Ğ4òìmĞaPhæÂ•€ê	\"`\"q¼¡’iY±6æC·`Õ.B e7S§)¶tGÉR%òa'¶7‹ğs†NNAÙ\0Me\\¨™D03b†)mZÉ1jy&ÒaN4dÔ˜†Fî€H\n½ï4\\l‹Jtd €PRIOPr…d^“TÕ@È\\\r!Ø4™c_P™ÂBDĞ ”3[-”‰J\"Ä”ƒÏYï9Ó4é!s­U‹Éš<4Ìá¬ç›,AŸB\n‰R â ¡-\0004’¼Ä‡£~D\n\$€oØÅ‚\0†ÂF%Ç`\nE*ˆ0%Ae’¸ñ	Ã„{\$¤œ”’²Zw´r~Æ‰òÒê±k•¤)¿0ØPÃ¬â™mE¡T8U<EVçPÀ†%[â¤&/ô›“„`§RæHœ§¬eÂ€O\naP©r+Gcñ;'µÂ„†³,\\g€3æ8À†’1g•;á‘ÍJJ’‡^1‹\\Ñ„2Æ°@Îî´Dø5°˜H’/E¤t’£`\0F\n“ìÒU²‚æœâİ¯öJÊ¦%rËLHe1dÔµ%ÀL¬a*„'\0ª A\nö\0ˆB`E¾l©†›z—Âƒ%2¬µßğ	giç!gP¬ÃQ†~m¡\r§-Ğ–è{%OSŞØ)›zÚLš(i—T\0Ú1!Ñâ„²FàëÛ;.\$7¹4üÂ³%°Q¼TtA]Šcè¢Uéóu'„oE)ÙIÊ7ìo«¾LÁØš&'zVqt¨Üì„rxOšyI=ìÜ²-œiF=®tì„Â@HˆÁ°‚¸d“%ht Õ.{)GŞƒ\rc&e®ÀÓF( eç¥wæ#(‚Hn0&)ËÁ’x—ôÉ\"‹P¢#Hº\"ì3ğì„B^cÓ»mÕ&ˆ#^ÇoÃ(ytøè3ÚV½=ú,7€gLPg!e³d½—®Ù¾™Ókä·0\\´”„l†ÃçØ¾MdÖ«1cdÊ}¦9f÷È*†Ñ“újšJ>¢J©lQ„\\’ëSıM÷r )„ğAÁÁ¦`ü\$‡ ¢äxĞ“HºªFi›e8S‡–½tõ¸¢âÜ0Ó»¬ª°±d4™°&ãHõ£öá2ì#€ë©µÈœ6ä’i†@]Â÷K„mó–Ä¹>ÛáÓ™¥ÃI©hìÜ¤Ü¢1s3¾¤\rÁaãÑz·/#İdšÇw¡ŞÜ:='\0ã\$Æ^Ë/mLh¹‘å>«İ^·MdM™¡ÀĞÕğ\n°ùıÚ9„àyĞå9=”\"öPµPAFå‰%\rH¾¤F-Bd”\$ù…Ñ¸ßœ_NÇ	¤¥#Ò—C¦Å™ÏÍégMçùD;Ì|e¹=\$-êCfÁ&5‘µøF=]§¯Ö\"“€]ù“¹Ñ¯mvJm0oÎù4Û&ÖQÖµ´ö:`ª‡‚î^S±à1+ä4%ü¾K`\ni¸)+ä×¯P7Ê½mÿú´‹±¶&Aä—†Ş”şŒpÊ£`öÌ^Å,böBumó/XéFònOi\0`ÖBĞobn†ìî”\n­ÀšgqGIvÜ%F(HI&Ã\0€Ç‡‡éxâ°L4®¡\nBÍÆ¼@Î¼sîõ°rÖëÊûP0v×\rtóğ\$BÀ„Õ€ZG‚j‹â\rkú\r¦*o‚^£„:&ª¶0`Øœ«@O¾#iŒ\rÅH:‰|*	Ü./²¹\"*8Ìµ\"\nƒ¼«\nãI\r³Ñc¦•Å\rÃ¸ß­mëÊJí^2b=\"Ö)lè¿†<cÊ4EÜÒPˆ\"Š]ğ|=Î•¨ù\0Po1,İG<rÊr.±6ÿ*”‘NğÃ¬#•1cP8±Kğ×€¦\"§Dï`àÓÜs¦ŠAË´MD8a¬&\ràÒ`\r¯\\Ií‚KC\0(ûq±q´5ñleÎ¶¦ÑrÕQ»ñÊÖ†_‘zfñÎIHéÂ\\Ã\$b)tŞN¶#qªÿr1ó1m§\$#p.!Ğ3ÀË§2næß!1ı!ip3¦#/Zbó 	\"’3#‚7\"m|pÂ {O(ÆÀï‚Ü\$²FØ\08‚lÔçÔs®•%²K&&®¸­éO\$[Š×ã8\n’Ùñ÷\"òŠİ.O2ˆÙÒ”€p–‡r’QÒ[Ò¦Úà%D­cVÜäÎQéCè¥2ãQa,mÑ*‘A#bÉ\$ÃH\0¤ğÏx3Ã\$oÓ%Ä0†naHrd’\"†Ì‚’ùt‚o0\$\0¹€ÒqbÖá\nnÂpŞgl&‡1Í¨¬ò—2â‡ä,eÄ\r€V´Ä3)Üø)^7	ÆÏ*3c.	ıD[\r(ş*\0ª\n€Œ q\n’=È‡¦¼!c¶<\"Jââ¢0!a†ë°tLàçóŒä³˜\0Ë9sš”¯Z â±bj§L(Ü[qÖ&Üpúú3ZiĞC\"ìÛ¢ óÒ\r`NQ3T7SPÂB7#Óˆ\$Ê1>.\"d~íb§q H¯ÔF=&2Í\n4¢&§ÔÜ¯pi³§0Ã,&PÌt-c¢-b=AD,™3¼Ì…6!Ó\r\n€à)ÏñB£ICÃ¼øCc)BÓ€!s%Ft(SõÔL¹í\$ ¦k.®Ë\n,a+f@÷„°iŒiíJûÏÖiô–\nÃLp í`Æ\\¤¾Á”t!£1§Š\\F£ìM@ØK”É6\rõl<ÊD\"f£Åø7Íó0JÔŞ9g.¿”WàŞÉCd4Ä—G2Ãšö‰Ö##ÚEp\$`"; break;
		case "no": $compressed = "%ÌÂ˜(–u7Œ¢I¬×6NgHY¼àp&Áp(ša5œÍ&Ó©´@tÄN‘HÌn&Ã\\FSaÎe9§2t2›„Y	¦'8œC!ÆXè€0Œ†cA¨Øn8‚ˆG#¬<ät<œ'\0¢,äÈu‚CkÃğQ¼äi3šMÆ`(’n3ĞdæĞÙ8”Œ¦K…Œ¦e•Ã!7kÅèäa2`DKA´Ãx¿Îfr»£A…œÍòc¤ÎğsŒÛ„5-Üd™ˆ20˜YÒù~ ÇI†<Ì»ŞÅLúšüÛ¬Lğ—÷boáñ˜ª*¿ŞLÎ@¢şWÜ8µ†ºÕsÈU7ÍÆó½\npr·GH†±Š%2Ìº_Læ:¢ës¦8\"C˜î·ˆè¬ Ãbà‰„Ì×ì–¯ízh›!IĞæŸ(\n4ÚCàPœ’«æ:\rá “##¸Ò¨.b´¹e3|'1 ìœ<‚8ÊÑ±{¸<¨ãk¸œGîÚ¶®§˜ì7B„2o¢øû·îƒ†¹J‚‚pË!Cs¦6: Œƒjä¤¿/Ø@ş \0áB£Æı¤KÄ*ÙKO²lãHè4\rã«¦0„ çA`@QƒBf3¡Ğ•˜t…ã½D2r9ËpÎ¨!}HC ^'ağÚ·!kÌ·2É@Ş7xÂAI£†2K@P¬£ *º:®ØŠ×¶/ªü²ZˆXì4Œ£¼L<¹,€+Œ#Ü¹è(J2B#Ê(İwj(‚‰c|ĞÚB¢Â2 ÍS3\\«ƒE\rëÖ™ßã£&2ŒÃê6:c²è:ßXØ3B2Uû0·ş:\\ëÃ¸˜<ƒ@ì·4Ck<šáBœ±ÔÈ|4î`ìº|¨ˆœ23² PËŒvM\rƒbö¾é!hæ1²îà¢&£]ı¢\ràSX8!@R\"àÛ\rƒñ@Ë–Ä‚\rcPÊËBz.Í¿ÛNÖ0Ë/«î9î[` ·Ûkúâ±ŠTTŞí°ã\\~7&Ö—Š;bHÛ;«ëŠòVÜğÇº]®\"YÆÕ¶YwSP’B¥jÍÚ*/\n¦Có`ØhïL9‡Â~öˆËØĞó>J2ø¿÷ÍRƒá¡iÜ\\œùC(ğŠqM‰Š7pèšf¥`Z4&Ë|,Ñ=b*3Ú2™.Œî|ñlÉp!üõ>ØxA4.<E\$iW¼%Éß¯L¢ƒ((`¤…PèÿéÃGí\$<”°èGB hgF¡]“êŸNlTÄáI7¦ŒJJ”\nY†)•6êŸT*R¸5R•Z­?%Í_åf¡Ùô]ğŒ10ÎšŠ\r„À80Z:\rAé/Errî‚äx‰8ÀZ«ĞACƒĞ>&Au&¥T¼.SŠyP* î©l6UJ²<ç H•ú³V®88öNâE(°ÈœG}MY­á¨˜\"€Ó—(1n#D†œ	+!a´ädrl[Á\\‹°8È0g“Ì=P„¥²Ä ê)]„38ÄêıÔ{ùiOò(UIå@sd,1œ©&K¢%.åä¡(¥¶dIªü™eé#C&Äš¡@\$\0[3¡DÑC  ‚˜ÄŒ»j1¨8¼‘×lm(OÈ±F·Â€^e\"51:DĞÌ\ráä6Dü˜ ‚èO²Ä‰1Ğİ)ÊA5\n09 DöïÔ:¹\rÁÁE(Ô\nÕŠ„\r¤1†€@›ƒ:›•³b0âm@¨%8a)… Œ÷{6<Ãšø¬Şøa12E›˜¸QI!&2æÙ¤‘’hÉ±B\ré6P˜:‡Ü<ìB¡àb_)„]‰Ñ.Å³	˜qbˆ@3Mœ,(A4(:Îj\$íc&¨‰š¥m—û@W-¢ ˜€\\gq*À#Sf¤Á9«„¼˜“9ÅÍi;j®Ü¸-ôÌ!3‰¥Å³([«\"%t)_IÈSj`´4¥¶£0T\n¹/¸ög#‹Õm¢‰0¤Pö2Â%ned'\"[Ù0O	À€*…\0ˆB Em·L\"P˜nÊı^é–¨¥UË0ÜbRJ2Ç1RèÆ/cí	Ìı‘F2\"Õ­Şü¤d›RæAVĞRácİ/n¸\$ĞBµÊ„Pq‰gxŠE¶,±Û!6m­½Ì×ü•O6Qè8ë…eË2Ì\nfÙh:( NNúÛ‚	¹7§ĞPdíö“¦˜!£Æxğ#Î¢,+iF<Q‡KœãBù6í\$Ãô¿³*÷° ˆ|º]2\rF†ÀêÿH+O&e9¨†)Šè°Ì‘ü ]2¶d[kue-Å¼2™u.æx·äâ3[Œa‘\$.Il˜­âH1h!4ÖVÌsC-ò{ºµÜ–PCË¨C3ÁŒ€ †LÏ¤ÄÔy,·¾ÒoôÉÃÓf”¸#mN6dAå*ÉÊ™Ê;0GıˆJö•î;\r	%·v Aa V­pœ˜\ns\rçù;34ÆC)!‡ıÊRbM‹ªñå9x˜ğÈ¼fî,a.¤iÓ	á-InÓ!fØr!ğ\\ïJ›½÷È ß{÷xæ2s)E/àdvi”&¬ÈZÁI9 ˜¾µãjx8tßÇ}°]¼-Fõã……rb\r#	‰¿\$jäÂ\nOÓAµsÉŒyŠO½]ç®‚’Z©)>‘l#ò	qØW¡‰Ä¤Ûi¸±àKææÚ£<‹×`fÜ%ÕĞ¡³ØˆÛBzÅ¹n/’`IªsV\$Â“™ü¿–c=Äç	£Û\rÜûÔçÈõüœE¾òo|égRhôR{ìš‹z¦!™ÎP[“ñİîı7ÿåõêJÜ•–äfÑ(dI¦f<[±_(Ô8¤£ôeìIF1cÇoÜ{7§èZ±[5\rh´:R|Á›âŸ‰¯´ÖÅûb‡INÛ3××¯j&¼³¼ÂCÜ ‹Ô'8¥Cì)ßÑ^(_ˆŒšÃ}Q>XgÇ“œç­7ôóŸ'¿…6ò¨C¦òÎ‹oü°°şÌ8òB;\0¦æ¨o[(¶àÂêp)äş­ìäMòá…Â”ƒXâK0(Mï8å`éMäáğ:\r.ïîšÓ£¹Ap)o-\0Nüé‹‘í>&,ÿmÀÉeÏï¢:	m\$¨Eé8§¼jËÆ)0–ÁÂdRÁÀ,E\$‘êN“©>&â„.M³·	‹7	àÜRD^ÃÌe£’a‚&cPÓp¢g§¬)}ğ\"êÒ˜ZÆ’l-0ÓMÅ	Å~k¥–[°'0xALı\"	\0qó°ˆÙdæ¿,ö[ÀŠqp,ò,*#±6’pwA9pnql6s±XÅeÊf,Ì;àI¥”Ì‰t\rF²Å/¦\$;pBL©ÏÎÿqFó#pQˆ)1QñT#&6÷D¨Òé\\Ä#|EøræáCÓ‘[£Â\râl‘´îcZ0®_‡\n{1;–pÌÙPÛo÷‘¢&Ñäúñ¸s1ø{%ò_q‹ô,O®ÿÂNùÑş11ÖÔÍVÁÃP/¢ô6 2\$­I\"‰Zš† )\r¾ÔR8\rr=\"ÊæÕ(Ûàƒ\$\"r¤²J_-Z9‘ß ©&kŠòñõ&ík'1!H·!hÕÃ·!ã§(dl\n„bhO0CeøIâ½ñ+*CÊÙÑ)&†Í£îq˜_€\r)ê´‰îørd(’L{£ìgeãlD¢`ìÂeîQ-Äø)\$-.QR	eîEâEŠ˜a@ƒ.1jaMı#N&åNàïà†4 Ø`ÖAÂBôõrÄ‘ÿ‰¬¸Îp/P¢“Ät°`ª\n€Œ¸Ó#Ò\rêd#³œâFr¯\näóùs6k'Vé^bãjóqUVöƒ¶9Në*òM9˜¦~³85³<6chÅï„¨ÃvBR,Å“;'®\nhP¹°ë)‡‰Å’ºô¨C¯ØüƒBÆ¬r/4ò¬=¬\":gÒ‹O>ób>ÏÊµ,øsæ7ï’\r?‰Ï=Ã¦\"ÂP2ÌI6¬¥>ì‚Lü  ¦«Œ<Üpü¹€šÛoLı3šO™D+[Œğ\"p‰±.,ÎÃtÏ\r \nfÔ!ÄÖ.kğÒ@ƒ´M`í>&Ëñ\"\rÄ2ñˆÃÏÀ¿ƒ¾^ á,Ê¦'\0îĞ¥ù)@È¢¢\"L#.)4Fd!@Ò"; break;
		case "pl": $compressed = "%ÌÂ˜(®g9MÆ“(€àl4šÎ¢åŠ‚7ˆ!fSi½Š¼ˆÌ¢àQ4Âk9M¦a¸Â ;Ã\r†¸òmˆ‡‡D\"B¤dJs!I\n¨Ô0@i9#f©(@\nFC1 Ôl7AECÉÀò :ÇÏ'I¡Şk0‚ˆgªüºe³Çà£”ô =M0 Q\nkn¦É!Éc:šDCyÃŠ¿IÄ#,Ğäda¬ÎòL\0êp„Ù¡ŒT €É2áÌf£LğÊjÀàÍ2BÑ„áH»ŞofãÈ+k·9İõ³CqĞòn:âD“Î­ˆ™ßm·}670Òyç\rçG€y;Â¡€¢©ÎÂ„¹öÃ\\òb†@¢t0õ.ŞE\"ìD)“80I{ŞcBŠ†ãæ‹£;†Ê.0¨CŞà¹ëÄ›„\n`È7£:2»ÂÃÓ‚2¾C+H	ú„¢\rK	x£©*Zš'£lPæ¾ã+0‰{Z1À((¨Ê©#zD¾)påBš›B8Ê7ÇC ä½B“\0¶\0ŞŠqBD9<‹É%,àP‘	#ì!NhĞèƒ|ØcKï+ÓŸ Ïƒ(æ5OâÈ½D”A0YÁî«´L›NŠLm4ë¢‹°AÒCX‰xĞÊÁèD4ƒ à9‡Ax^;×pÃEÉ±@\\7C8^‡ØnÈæ;Ø ^'áòbçŒmz7ÖVÕ!à^0‡ÊŞ´#ôô )ËC¨Ö:¨Kb2¢\ròõ4²?‹W{H·C˜àÊ¸Ã¼ş'IJû(Ë€P¤Å(øÊ…­!(ÉN\rC ‡b6'‡ÌX‹2;BXŞ6G)r¶®ã²Æ ¾@P‚:§©[\"?-Ù)(0Â9'¦*lœ4ãj,M¥«HáoŒ(ø#£pÖÕÇÂ\nŒ:d¢=\\Ìx3ŒƒÒš\r‰‹+(ØC•{ø1àP˜4¯C£DYÔ8:IBÔ¶\rÃrk*\néPÂ3¥÷Ú/DHtR9­ÓÃ†]wk~±¼Hh¦(‰€PŞ:ìÎS\0¸êÑ´³õÀsµİĞ *9 <œÇ4»}V](öR8¶\\]0ªĞ-½ÃEâÆ²¬øØ(BÖˆÉt«íhÍ¤éjd¢Ê¤Cv¥¾±ÑN	#n‡œ1 PŠ”{û[Ì–o—?ˆB'h4u{veãÅ'á\0Ú:Ïµ@Â³CĞwFd1§âp¼ˆ€c9ëinER³B™ÄÁ¥#ò-dÂ\rFú~Ä*Dƒ@\"a!%Dïià?˜K[QH8À(6%£Ò¡›£:R˜3AƒÊyOd?ji‘‘#aÕÒª@fa4BIG‰SH,ÃÊhn(—‚^Åc,9à¸Äw–GâQ‰Š}Ex¢¢›TëêÅˆ´âáF@(µ‡Æ#4I@ñ­FØëÑ‹/qÎ7GxòCcÜ`I¬² E'FZ>gD´†@ˆÖy)Œú/<ÀäAŠQˆ¢*¢SÂ¸UJ£UŠ¹X+%h­•Á›Wr¬9+õ‚°Ã`/4ä¸:˜ğ²Áñ§H'8LÁ‚H™T9/áåÀ*UN€bÊO¨f-¦É:ÍˆûznDáR!0@È»p„fiÍT&Ÿô²ªµW«f­Uº¹—jö^¬„±(xn¹>Ìu˜Áñµm„<2x.¶àÈwBaÌ7ÇôIèdC\$ıS˜\"¾ÿ\nÏ'0ìD‚EÊk}%n\0·Â’¤Sp%áÍCÈ8@P\$…¬ãÎ&v^ºA‹³Lâ§&Ã?%¤ª/IcÄDÙ•,P‰²ôÔ\nvw*‚§0Ã8_Ì˜oDÁéVG¶1EÚ»Dâ°Ö:Ê¼8\n€‘òB^ÔD!«MVb6ÄÍltTZ& `POÁJ¥ÁÑKC·ÀPÅ-¿Õ6ùXÙ`ª\$Å²†¨ãV¬Z4ğÇ„nCá1„]%YbCjé{ƒÊ¢´HƒS:€¬6—‚\\]\$°Y¨†¨ª¹ÜÑ/®¢ğ†‘T9TR!Ç?„ú†[RmYšdño°°@Â˜RÓÀ)ÈÓa4Õ*Z¡Éı†Æn]æë¾Bµ5¼õÉ+%\rø–ÑhƒÜ3&¥&IAwEĞİ…4ÖB¥éº'Äµ\nùw•Sò* ÚÈY°'ªCûæ¡›z/VÆFqxFl,ğ^¥,àÓ&YÍ?°°:ÂhpIx]íæ‹A((ºZˆy\rTTBÃ\0¯99\"&µÉ„ÇôG®f5ä 0¡ÂİM’g!Á½ù—pŒ+›óaè…¶âCi\$	l\" €Ä´@SßR.ŸrNñ‚»†-Á]“³tH6‚+º‰¿Æ“`)i	È\0ğ‚¸ÈMî“€.›¨1›z“n,íƒ¤c¹ØRçpŞ¼ŠÈy—¸wœîi?êåyàá˜d\\òkÑumñ,.Ó:\"¿ŒS“¸ÇwÜ¤´QGÏ1Pt¤÷Ÿï`ì\r…|î½ÛºHÙvk†\rëD9¼g>Â×A]+¢‰£‘cùrgqÑb~#ƒ‹+÷šo\níX›kÍ(,÷\"¤.\ro*%Ø’ö‡M<1_ó£Ÿ’%¦×§œƒ]…mÙxz\ra¤£äË]õ!AÔúZƒCv-eÛv/Á—F\\ŠÙ¾î-Àîåö¹å;ÇçËó ğÓZdùk!¦èæ7¸ƒ\"H7»{¤Ş£~ìˆ¹·e´„5Øé×‹:ÆÀ5çBî‚C½cÇ6]¶úK¹ÄÂïÔè7İ7{³¯bÕ3O»µçÀÑ©k\\fµæR·˜vq_‡Ç´)`ë\r]`FZÎ°\"ZşôuÑ“Ã›Å ï9B T!\$J,FÃºú>6¼ÎB¬œç\r<±ŠòÅÉbæLÊ¬óîıÉ—ÜÆÛÙ[póQ|-I“dnkä=ˆO˜Á?Ñ—âT\"Q#Å¯Ìri |Ì„C]øñ‚™õeGØ?6LÔ¯¼nÿâ÷÷á«©Ó©0øÿf¯<”û¯®ÿcğú¼+Ï¬\$`à¯¸“Œùö/¬BÿğÿPüp h¡ˆ\nŠ1FÖm¯ÈY-\0Ëˆº!â\"åŒÊh<!ø(ĞLác4C¨pÿJú´Ãh „Ì•‡(‡òËğvE#È‚Ä\nK\nÙ0PHäoËÎÑM‚vCö'–ÿÅÀFcŒ&b3\nA9ãMÈdX¸o«¢œgÄ0æÄ&‚\"’än şŒÖ¨-œ,\r¢ˆ¨şK°à¨\rš\"è¼\\àê%€Òçdê\$`åPø4çJ\$Œ]‚^ÙŠNB^ÑÍ¤Ç(+n½Ğõ1ùÏ³‘3ñBÀs€¾â\\º(%åä]Hq&4îfÆp&¨\n:°JÊi#øC‚~.` fæ^³Çr'CšzM4Ò­g’ä€¯Qlä€’ê¥oûïâ²¸¦êãÌe@ØD@ä,`Úd¦@\r£º»\$oa>‘W†’kà„Nj¶@Ñ ÙÑ'¥ñ–%íñ°œÏàü1RÙ\$è²†XYåò Qó ‘= à¦v«\"aPoÌ}çã!qK!ÑQ#ò.æ‡m#Qµ Ò>\n°ˆ\r°xç’5,‘!q'%ä°ØŒ;\"°úHÈy\rÇ&…Õ#Rn°Š/O²ù¯ÀùïÆúOÍ2fyr‡r‹(òu)Q·'°àcläìÊ`í2Eí#ìç(ÎÎÎì3rVØ’É+ÎÑ-0÷#rì0\$ŠëC2ë*5£NZ\$òÒ­/K”‡FÉ«œ€äB#*°GG\n8Å2Tæ†&\"6\rÄh)D¦'¬I\nK/¥Øµ®ÈcæB(Å€@õ0Š,†B6C„!¥XEí,–)²Ê„Rß:²üŠnÀ4/3ñÒ¢£ \n†è\r+(’×\"„_.~_±E.1÷#±,(S‡9’m\$ré àªuÎà_ôè…üî ò{++!b3,M¦ˆÄwé!dG\"­©=,û=“­!ë êƒJšsà<s²}Õ?ß=OüHƒønƒÚíbcÜ8ƒ”mZ!¢Ğ<ËÏ<3şq††ĞJ0EÍîY(•&³<Ó£&Rƒ*S›“ ô9(TKSç/>À@yæ”™“v4£ADeÒOóöÛ”dz4u;GÕFô:Eè€F¢N¢xd„Ê\rgª5tVœÔ@H)z“^¸Ó«.séô—I´­8Ò'Nlu\niI”«Góøv¨zÌndq½%T£#ñ»,1M>’?FíçÕNîÖîtŸ!‘ùD4öí´û²—\"cõE²!Fäí¤şîÃÂïs-TŞˆú„RUKòê=Õ/RrãQCyL*àï•\"ïÔğ.õH%•L-c²=ÓòGÀªMGˆ\"2ÃOğïV'„McD03\"²[VO7\$Qc¢T’`qd}E4H<‹S2d¹eî3ãCYÂÒÖÏÅF(_Á@’~E5¯\0•´,ƒg*\nÉ[ïÇ\\0d3c3ât|5² „r<u¬&4\"8^GÍÏ Ò´`‰'’›Ÿ_2˜şf	+‚ÔK@ØnÊ\",B&¤œj:\"¤:¢Ã˜'£Â&ìä1¬Şı•Û4§û0ğè¤-ˆ!¢Ü\n ¨ÀZI`…“\$LØ{ÌÜßHÉeƒ/.\"Ã ÂÍ±kYfú2·r4Dvsfvî!¨Öµˆˆ›„!3TŠÙ§^ÃĞñ®ğzV*|5pÉHHI¢v9…±b,2ùÆæC#Ã©ÆƒÎ<:ìZ#`Û@®ãÕîJ,.dPå2ÃÜ>\nË\rBÙ\r£Ç¦Ë!b¾Ìˆêœ6G=râ+çæ#j‘3qVn ‚h6èâ)·rQ³J71r7¨\0à8ÆÉ7/q:…÷9S¼7¦ú8&ª¼ëo\rvüT¤j\$î‚1ccdº¬Bôfñïwn%äĞ>­eŞ\rGbGÆÖH„Å/êcÈ-Ì	÷B¿‘|+Ê4+VFT%Ît|-&µ-Kp¡xÄ2d²¨tSdšDÂS­´ÖÂ6gFJ6çÂ%ÀÈs¤Üfâ:oL¹àw+zHƒ²<b6"; break;
		case "pt": $compressed = "%ÌÂ˜(œÃQ›Ä5H€ào9œØjÓ±”Ø 2›Æ“	ÈA\n3Lfƒ)¤äoŠ†i„Üh…XjÁ¤Û\n2H\$RI4* œÈR’4îK'¡£,Ôæt2ÊD\0¡€Äd3\rFÃqÀæTi‡œÄC,„ÜiœØhQÔèi6OFÉÊTe6ˆ\"”åP¹ÁFó‘¤Îi7Mj\\bP¼&(±„ç)&›Ì†™	:\n\$›wé624Óï‘—OˆJK&ó¨€ĞaŠÒaG,lÙ®2Ø–ÓÃP\rNO)#c¼k·G§Œ_\ræëy»¥½™sl5=,Ö9u;8=´:IÁE=Æ Î\n\"ÜM¸Œù'67¥ Pª9³â¨Ü5Ãxî7#’N9%\"#É²Ã*Æ7¸-Ğè‚£‚¿¡Ì°æ;°ƒ\"R(0\0ÌÜE#«F©jÆË1ÊƒDa–°Ê‚¢(Éè@5&mCT” åĞÚ¿\"\0T\$É;)€ä0Bè’Ê™°£x)<C+Î2À+âLË†,\0…\n¬p³Œ´¾kò6º ÓÛ-ëŠç:\nhËnMq|Ó7É\"+¹'®ÂjğÂ.NÂöÑ¥ò€‚2?crıÃ0L69Ã°ü60Œkê\"û/Q›\$1Mƒ¸Òå>(áDHX‹ØĞÖŒÁèD4ƒ à9‡Ax^;ØréJ¯Ás3…èÈ_W¢5ˆÈ„J|›µ¡30‰jŞí‡xÂ%3ë~1.Û±B ¬ÊŸD#zÜ:Éó+4Î\$NÃ‚øŞw«2Í³®Â6§ÊpŞ;!Rã^áBº:³Ã:\nŒ\0Ä<ª\0N)‹c¢7ƒ«¯¡øüîKK@7mnNá„\nİ\0&kxÇ-‹(Â:ØìÅ²õÌ2İRì#dO\$qRcN• ¢‚N1ŞŒøâé\rš½.6\rìó'½(Ë>²e®\núîKÂbmUËÉZZ—§R <a‚”„Z@Ø‹ÔíúÏ\rÙ2\\œ„˜¢&L›Üîû©{`Ê=@ÍÓré\$ß÷Ã<8:Ô!°·ĞçÏJ/G ÆSO);İ€V¤4·Èc\$êZëÄ›#.>êæU–#ˆ(ŠŠ»’H’6ÓÌøŠ<y+·@#Õ;+%OÇN¼J\rn\$¨!\0ÛCu­¬Ö—¤—/PpÂ<Ü7Sñağ†í¤<k[ö‡ÊÄÄP‹Rs³İE-ˆ17èGéMFÁÍtš\"RÚ˜!g¥ØÙ›R:…ƒxfÅÅK¨_”©Ø4dDó@ŞLIpyFˆ:ª‚Ã3<\rpÃš%f|aPaá…ş?Æ6¥KpeÌ®X^cJ€r„'í•8¨ƒ™(%Fİ–%¸G‘r¤Rk 9+6nh‹B—V¦Ù\\+¥x¯–ÂXİc)C²VZÍ\rÀ¼œ˜•¿Á>§û?ˆ	\r9M˜ºf‡ÑR,sŠÊ›¦f´ID+E˜ékQ2´VÑ•]«Õ~°VÅXñ½GˆÌ;kQk<pàoÙ{øOy1*Ì	hkBÊ¬‡B\\îIHA,PŒ‰5ÚEKÊûQÅ½Ÿ™x¦…•w\n©½±d,ZÃ”WHìT0†i%â„1\"ğÑş*£”rI!%ˆY²–C¸GdÎ æœ4\$PÛÀNOÈÄ½œbÅ=æ*\n (!Ç“?\0(( ¥x‡D‚fÃ™,äT6—æ”°c;¡œä›³z\\SÏì±)¢ôŞĞQâ%'ùÜ¹ ÂİÈQˆÄÌ¸œh<IÉÌQê¼¾­¤r¥ØnºI¢9*ÎY#{Æ^MiÑ;Ù£ƒÁ¾] À†ÂF§ÔÌPÓRP1;n³Â:ºdtëm¤()Ş›Ğ±2&„Ú~ÕD%ìJUe¢¼ÒúfËH. \"¶x‹¹€38\$0òmhCDŒËs–XkZ)è¨“—˜·)*zmqœ£˜«Ã9QuÁ<)…EM]Ilrà€3¤ğÜY,\\Ô¹‘óšÛÉ‚Ö%´*S6ù…u;A¹úµZ`ÿ@T/¡µÂè©C†p®R\0AX\0F\n”Á­ªîˆ%àf³¶P9T ”M¹Ÿë¼—Z™AY»{‡lğœ¨P*[ûÂ E	§TŒÎÓ!dl¦ GF¢HçÅ-6â\\L/èpií0Í´SGàÃdÔ›¯kÜˆRy|®˜¹KªübªHxKIp›Şå\0›—djš€ÂJ\\¡bÈ%¤Œ£ù?¢2ç§aÕä´’óò¦@rÉÂ\$ÄÒo±I!Z³“2*j^±’' (+â\$iÊ:–g'Ó1S’t•&6ĞR‚›T;pŒÜ›ç,ş_)ŠQ¯9RóÊŞ	Y”\r†Xù—\$¼üŞDAN+œ¨D¶¢ñğL\réN‘2jAC›e•\$À:=gIVò)9’&xif*FÃ(wÍ†¥¬h²TdŞ™¡§\n®+YĞ0Äm·\$LyÌ°<DöR¢¿¦Ô†Ô”¾ÌBZÙ®H4ÜLvñBËîÛ_eë¸Z k ®€2œyØIk%[RÔ‡\"·²›ÑŞ…ù•ì=:Çt¾RÇr˜ä}™Æo+tã³Œ„”]XO*5:`@¨BH\rhÂ¡˜/dÔâ0št”„TBŒMËSŒõ(1°^TØÛÚ5'\r1^dl7YÛåi0¦´Bİ!UŸ15ÜÌ…MÔÄåÁp	¢üï<óìÕ!Š6è|à½n`H4û/:Á›²;ÓZ¡’½ìn/ôÂH¿=ì2í îËÊ5åLğÉL>Ğcºt…,Lß·.áÉCÇy.Í¨ı¡²NÈ,®äg`Î“Ãäh[*lGf‚ó™+š|iG¯‘LÉ\n„HQíNf¼£Òá=|#ÁÜ2†'ô~<k°¾™-auàjÌôQNåøù.ãã“\rÅ÷‰\$\$s<TaY¾€&ØØüµ>ŞôûÛÉ­¬Äë/£Ñò÷`?Y…tGº{\r'ÖÒ&WéÄ¼¯ô‘{&îDÏSoÑùiıØQËßÒ‰ºgÍ†(Â!“xK¨’‰d’‚Nô0OlfÍò!ÏI&œ<¦ ÁÏëÊ`ÿf¸5¢\nÙ\r¢C/Ö¥Î°\n‚À',ÚJKÀ‚\r€ÎQƒ”ÚÇæd Ú4@ïÌ>KOècí”ì~PL¶¯¬œú¯ÎÊ°v³2L/?)]‚øt/İfÉ:ûoÎtÍ^\"Ï¨é\r\\uöş0­\nP°û/Ù\nÍÂ%ƒ>énèì~8Î‚êO¤èÌÔ%”çPÊï×\r¢5¦wNªêãb¾pÜkèb\"<0{°Â7-È¾±Ğ<üñÏ			/äüé„Â&DF„ÒQ‹RA‡*)í²˜ãV=¤.–€æ&ã“%f,‘1âLFó–#	/Nöd.ÉQ:;¢˜·Înfp/Â2]gMÇ‹ßªÜ±ıí&u°A' ¥ÂìßÆF\nÎfıO´_/İü¬üñ¼I´ıÌ°#Æ2Cğx†a\nä±Ø&1¶ı¨¤xgr!QÊŠM¶sjÁ. zûæV\"fŠô°X§]äQÑğ@	^èâìvªşw‹ªŠR\$væ_P¾úÒ23r7P­c°i”Ñíµc°Ì'#qşñ†“%^Å§#RNæäî{P0Š\$âw§R-§x§|x³	OÏ(ò“(ŸÏ\$‚<4r…)Rf²’¯B'™oÅ2DúÒ©æKòÌKMĞŞ#lFƒ(#\"Ç\0¢ÖDËàİ2Ú,RŞ|æ{é-`×.é­.\"ä»/b<\$mÒŞcŞ²ŠüMö#Ò£ˆ=1òÇRT#À©1íºÄ°33ßˆ>®ñ× @ªâdö€rÀŠSJ.(E3#\nÓVOG/0ğ”Š@2ÀĞK`Ş;¤ ¢êşß‰\\vâìcrX…æä„Ÿ\rÓ‰&¬Ä8S‘\"éœf¸Äàcd££\$1ol3æ6m‚ó\rîFØ4Pó\r³¢> ØkF\r&´»àÊD2Š Ä[\"'dRÆÃÂùÀÂ¦¸G†ü{ë62Š|À\0¨ÀZdfã6b\"RèO¤ùoÖNåªñBşÈDˆ1¢~,(¢‹(ÊQª/oÆÒq¢ÀòÓí&Äb5âí6-,·È9/ôXÆö1H’#¨Ôf*[-MD.ƒìuÂf†¤ atg¢lÇcƒ­!Ã~a”FF…øeô¡4¦3Â ˆ­º,T¢ŠÃ%²Nc,ƒÈ\0,MÅ0+D\ré¥T¶şÃ+KÄ™2ÁLoĞ7ôÍ´Ğ#àà-ã÷>éK£³-(\n:§şM„)\$iK¥ìÿL<nXáõ¸\$ÓúzÅ^<‚m@ì5¯®çöj„b¿´ø×ÌÚ0­œÛ£6BìK“ğ.Ó2dG6ÆƒŞ-Ìc	‡Z3,|~`áDæ/Àî0¢ Û±6áA†mKäÛ\0001Âq0RIà"; break;
		case "pt-br": $compressed = "%ÌÂ˜(œÃQ›Ä5H€ào9œØjÓ±”Ø 2›Æ“	ÈA\nœN¦“±¼\\\n*M¦q¢ma¨O“l(É 9H¤£”äm4\r3x\\4Js!IÈ3™”@n„BŒ³3™ĞË'†Ìh5\rÇ™A¦s¦cIº‡‡E¡GS™Öbr4›ÁEcy†ªU¢ú¬z0ÁFûÁÚa6Aª1Š¦a1EŒ'99ÉA‚‰&ãœøÒrÉBr†š©—r2ãª§(„œ²o:ˆ\r­>yx›6&[AÒæp2jØF³.báIÊy¶‡¦lêÇŒ¸Cyº„n:Çcó¤²n\nëöcn–ñÜ6å´Î\n\"EŒ¾]A'>7¥`Pª9´\"¨Ü5Ãxî7#“h9\$â#”Ì3nÚnâ7Ã¢:xå\rØæ;±ƒ\"N(1\0ÌŞE+£¶:¥kK6Ê*Í!†ZÃ\n:”¦'a\0Ô˜µmjNƒ—Cj|ˆ?›Ö—CĞù>È(„¶®ëÈ)«P#Œ°ö¼IÂ›XÁL)ò6›µìP¯Ğ¦Œ·`P…\n­0°Â› ¢+½&µ`ŞÇA‰ê~–#*° ŒŠ\0ÜŸ-#|1ÃK¬:ÆCCÆÂ¢/°@0ÆO(Å:ê\n\\:Ò¨tEC X”àĞØÁèD4ƒ à9‡Ax^;×tïE'Ás3…èÈ_¢5@È„J8|š¶`Ü31‰Z„î‡xÂ:OĞÆ¼Ï“<Bj ù<N#åR²m6*Óâ0Ùİ—pƒx'Ï6‰!(0Ş§K\r“ä½\nèêÜ7è(J2ò«8^‡¸€P†7ƒ­Â²¡ø´¼ïJ«ÓF1¶3¼…5\$\0˜¨CôüÅc­à:¸ÈÊô[×B#cFOâ´@ÓŸh( ÚwkB‘2	6/¬€'Õ(ËBµd#\nïfâbh æéJV–¦ÎÚ¬<8Ô>‰~çƒb/O8H Æ–cÛˆ)Š\"`Ì=àTì47½âñNm,ë\\œòízt!Ìg'¼hê×S‹PAÂÂÓµÉ£¤ƒHØ†1Ò@¤7»ìŞp‘/ãu¿Õ¨®N‚‰#l<şB(ñÛ´<‚8SÌÓğ!w<·1¿g.ëB£„jé\rU¶s`:]°bYMÁÃólÛi?¢9‡Ø½¦4Œ÷hËîÁ˜¶ıLãğÖ3™êÎƒ·ù£Şb§wÜ×Š«ª^ Û›’:vÃxfÁ°¶•sèiÉ@o%ä°<‚4]T¹Äa™™  š«>PT0†pÂûcQJ2‚€æ\nNa\"g%†šä6aLùÉ\$áPİ rĞµñtSJ!`%VË!CQŠ´İ+d­²¸WJğ;«åP‚ÃX¡¸“uÂµâà\"ÑxågĞ·H‰“*aÀÓ§pÂªĞò*E„z¹pZáIÕdÅX“„Ó6¼U2ÉD¦R6L«tNVjÕ[«•v¯UüXXAÉb,göF_éİY‹9Ú‡…ßCíy§ì—0ÃŒóCk;e¸¨5w’R‡mNXÒAj7«¨ñ°Äè7‡a¢Z8Àn†²¶ \$fC4€ƒ\nb\rÁØ>ût\r0í DŒa\$2…#±÷sT—‰'tƒ'`æQœê\"Rà\0Û¼9% pR¼Ã¢@3áÌ‡•(E‰;âQsMJpàpÃaÜ´å ¦Ûr\nK\$œÿN\"ØÜÛY\n-¡Ø˜ÀÈtJ&\"Ñ9ÒÕ˜U¥7pT’È0îsCÛ(ZL¹´vÛš.‡a¾U À†ÂFZTPÒbLÑ<D*f³&Bo£Ò…ÁDğâ†ÎÙ0&DÑÌÔTYåi@(IàÊC‚Şg'ª)Ed”aVŸm aäÜ’††H!”Ç4´œUQQ´0q,MÄÚƒ†›G9†xxS\nŠv²’·úÈPgI¡¸µà@– u1|Ë¶2\\Gà5wkŠn¿=2IYNãã|©6×L#×CA;ÛI~Áx	ˆªˆ³B80TŸ˜ö;e({Ğf±V9T ÅÙ-ªÑÙhÚAYsnŒ³°'„à@B€D!P\"µ;Ü(L·ÑMøizXÒN	ÉyÃ…:0ÅF`d •Â\\ÔÃƒD—\nÏ­÷”G¨xÃdÌš®Uş£µdÃ×yM©ğÒÒX&·y9'G4¸Ë…#¤µ|¥9¼\\ç‹‚Ô\r*nÊÆåºp°²á#ÎqÃã\nïœ&7q	\"\0WCËìIX´1BEMcÅ<§œ+åøBŠ8:”G)&ÒAS.Täò2sÚ|pŸ¡1DeÄ×1fà‚õ€i1¡‹†ÈdÏ×é)39ø‚¦ ôÍØ»¶…Œã `È¡ñê}\rõ‚‰±˜@ßšÌ˜%ÁÑâ¹:—Œæå9F›<èvFÃ(w/f°¨àÍ“)(0şÅ\0¡†#m iS½Á‘â'®uÛT|†¸ü.¢Ú^œR|Âšéà‡xNÛ•] 2ÆÛÀCkÈæÃQ˜I‰¶IA²ÁÈ‚´,‚x’€gÜfˆ–šmÄÀPP'ÍBÁâÚÏ¤3IÁjœ¦_h6Û¿½åÕ¨p¨C	\0§„1ì’vômÜ â¸mÉu^	9‰ò²Äƒ6ŒE†rÆm29İãY8©í…I•_ 6<œc÷hp	|\\¯4‡]–ã{êä¼ÌÙ—	¡ÍÓÂCÆ9bxGyï?#¤‰DxA‰å­' ÄÍãÙWäœe™RĞãz×>ë‘¸´2î¾y{	í\\½>µô4m»´ºÈ|ñšÈvÜpÈèÑw³Ëo\\×~'räâ‰Ğ1ª!CæFİÄÎc:<)Å÷yr<Ã(b}®ç¹ŸÀ@RÉÑ%Ş=@ítÃ6ÙPió\\ÆÌñ6>rÉ÷(A!1á¢ğË³y4òNäòQƒ\"í?D`h¨7ã²Ôp²Ù&j'‘UOš¦óÄ1‡ä0hó1ÒÒ=Å¿è#5ó1Ùkë†“„Aù³÷è£öşó1ùÿ\$#”Ÿßå8x,üBj8ÃPÊ† 6ĞD ÈFŠ?hÚ1LòmÎÃ1b„ÂF*ÿ¤ì¢;-\0/P1†*	âĞÖí€C€%Oæ_.’c`×ì*fåîãT@ÚcÆ2\r£HNàÁÂõ†<×(ÀPìlpÌ^àä,zş¬‰	*Øü#`A\$ŒÇĞ	ìp‡ï®ÿP¬ıĞ°Ép´Çc ş€Â\$ïr­<ü0˜„®púpĞräbÿ\$ÀûŠ xĞâúğÇÏ¤Ùì5Nu#(êC’æ.†ú¥6æÏ¢ç0ş1ñíqè@@äÎŠ-ú'ÜıĞø7­¤¼­ªI°—	°ËÑ2Ú/hÚˆÛ	eğI¯ëpêÚkÍĞäÿqB.Úcñ‚>1¢2=bÔ*­N¢*0cÜò¤Œbj0\"Ì\råV—C¶*dÆò„`!a[\"0Oii¦2\\1q£¾*KYO–V|#'^(‘˜H\"„»ñYbYäœşqÃÃ>£çÂ­š;‘²IÏÜ\nÍX5PÕ0ºüËñ?\rë £'0¬É<_m[çd”ğÕ	¯¥\"E\núĞÅ Pèv22şP¸Ô%Í­t<R<dæ,r*¡\"o\0\"l,@Œ&†,Å!Læ“ÎnÃLÇ´çQ’+!g'Ñ 0ÈÆ±ãı²#È8*B×‡!ÆK\"i#2RàR¤2²<L ­Èö/@©'f¤RsG¦1„ÄŞuTuËŸ(,ã(rÚ.ÒŞuòArè²İ.9(Ğ]rš°2úuòº#ÃK0¢8úrÆ!òÎ2.ıòÉ)o¤Ù-Ñ3:Ùí°\rctFc3p\rä:â“8Û3>-BzÑS4Í¿3Ãw5@Ëf²ÔdM*B<§3;1ÄQ’å\r¯\n“{)Ğñ#“#8GÈÜròÿs+0sİB|Ùp*ıó†%\\c²Nm/MJ¯7ğé;„Ø/1Pş“#<Û9pÚ	6\r¯'æ6|Hq:);*ÃPbR¾ÊOä^%çÇ>â\"Ç#“ô1ğ^f È@bD0'PjP&yfl\rQ?†\$lHù„š0q*à\n>@Øk \r&œ €ŞE¢!RÌÃ <c@¦ \$òbn'œ±2¥àª\n€Œ q¦\\3æê‘\næäøE)BÔ‡t5”Œï^œÂ!‚\"\$ â.4¬%9è\r Ì\$®3P4 ²¬w\0ª(O´\rì@ô\\ôÏ\$S‚k\$†æqƒ—EbNOËŠZì<¬ŞÒt€>à &%\0IÁ†Eà&ŒR8Ê´¸vÏ ÙÑµCcF4niö)U\"şí	IcÅj¾}Í8BĞÚk6“H\r.)ìÕõ'Õ?u2ÕÕI3ã{5b>„(\rL‡u82ÕŒ&BéNpÀ)ägRL=\0ŒµÏ`ÈÕ›Mtfç*D&|!F¼ÃaL/ª ¬¨i\$`juvÏCBË¢ñÃP%Â„	ÀËMãQ8U.4%ÌÄ”Ş¶Ñç;G:&.ÀÃàäâğPÀ‚²ËIƒu@\$ë@oØIÈK@ "; break;
		case "ro": $compressed = "%ÌÂ˜(œuM¢Ôé0ÕÆãr1˜DcK!2i2œ¦Èa–	!;HEÀ¢4v?!‘ˆ\r¦Á¦a2M'1\0´@%9“åd”ætË¤!ºešÑâÒ±`(`1ÆƒQ°Üp9\r0Ó‘¤@d“C&ÃIèÂt7ÙAE3©¸èed&ìÇ3IœêrE…#ğUÆúi7M€¦8Ü 1mÖy1’ß&§A.´ƒ¡„Äe6edS!¦ï’‹‰&ãœ„Ë¨AÁ¡<ÜF&s1Ùd&™Ydß4e4Ó|2Êvµ™LôaÀ@u8e®üÓDï›ĞÊÊx©NÂçÜ×¢Âõ˜Æo»b¾3.—:r×÷ÍßÉ™lØoÃ¼í¹pÎÂî99`P˜›2 P‚ĞÁ\"¨Ü5ÃxîÇ¤#’â•ˆ‹{<0µ«8ŞæBªCh8Š8D˜î¸Œ‰XŒ7ƒzø¼¬Ëª4Ò±ëøÚ‹.àĞ„\n‚îÖ\r+2)I‚H¨'c£Æ´\rC\nVƒÇè¸³¯ºÌ:&Èk)ÊÊÈä0Œp8Ê°¬lƒ!B’ğM¾\"8Ê7£(èİ.rˆÊ6®iBBÙO³BÔ¶-Ë€ä\nh0B%²¬»T»MH˜7ŒòL8\$)˜Ü2®ÍH‚œ±	E\rñ3¡JDØ¢kä„¬ğó#í0ĞßÖÈd[C XˆĞĞøÁèD4ƒ à9‡Ax^;ÛrpTã\\¸Œá}PÅ•Í2á€\r«ŠLÄËŠg0=à^0‡ÎÓ@2Í¯\rU5ÊO²‘M«ı(&í*8Š¾Ìë>6\$`V‡\r8€@ø€õT=ï‹Ö7*[0ßµ\"¼„71:\nŒ\0ß€€Na™`1À!ÆƒxÂ75+áÏ™„4¹ÛàMÈĞÂ‡O‹{R\"£66)³:Íâÿ€»Â2ê1ÇL3¾á¢ÈuDÂ¬«ªĞ¹Å[zĞÜ>\rÄ€¸ÁI³M.£:l×¹²2F:ìÊ\$pºÍûØ’bR#qŸ®bˆ˜:àä<[¸Æêîc›ÀïbãNñ²,šÑ^®ø¶Óc/p4Pt †ÿ>¹’	ÏĞmH§Ş&lƒ\$2¬İ[¥7Š;“ÁlŞNfö¯ë3Êì{*îSFW¯iHÜ¼Œ¦v¾÷»MâHÛZ`¿ ñöiX\"Ï4Ø„¹ø£ZĞì¨P	u(ë00®óàCÃ‘gä\$9&°ò¾—á+Y«½â8_„Äüˆ8‡	ÙØ\$Ğ\0¸¤S’\$\$)#*‚øz™+Ae7µ…oˆB¢fA˜3ÅNJÂIx#í¬*óŠ©ƒÉÏ5Ô1«€æ‰Š5pF±e§ø’UƒÌİpàÊ\n˜)(hàÊR³‰Šà•…C‚„Éâõ)	–‚V¸	\nË<é ´Åš{UZKQk-…´·ºŞU‹…q …Ìxd=¼4…Ú¤‘‰L\n\rFÔÂLMi|.©%^\0à™KzËCAœ‚0ìxãÛ\0003±‘@êJÂj @ëu#ŠûÓ)íĞ@-	µVºÙ[kuoªÕÄ¹\$zæ	ÉÜÁóê…>—h5	’~XlÄç0Ö¼ÑZ¥gìJ&X‘øeN “3ÆGqe…Ş6»B›d©X.<È*2C“ë1!š]›HšQ¢|QTy`‡@Ğu'©\n\$Æäö²\0Òb¡‰²H°Ò_ÍBAHŠ1Ó8T|1³ÆËf8°µ\$OS İX( 14@Ü©è»9Ìt4œ„ {Hb*ƒ¤ñ—…¦ˆ_ê)0(Âß	]Eˆh6ªRI›DB4ÅL°»CáIáh°¢ÆSE—˜n!¨­cËàîu\\ù2/«R‚Ñ„ÒÓÍi+aL)cšç9L(Ø4ÒĞÙ0Ó²oÇN„%eE‰\$&dÔ…º²\$É\rÒg4µ¬ôXÓ’¯¬’†²aËÔ\\CdIf¨‡“~YÃK1©¦´7NCªOƒ™¥\$m\r¸ï3¨ÁhÕÑc¬‹\\¸(Á„5 Â˜T¤gM¸Bf|&T,¤è»ÆBfYˆj8Tî²Œ„²Yc%[£Iü˜Ç¸.Â‘ÃÄ·Â€”•HaÅG³mŸP¤å+›–))ä Œ	·±•õ¢¨ÊR5Å\$áÈ”®&ví4-)¼óÕÔq\$Ïò\n#KÅŒ&¤ŞÓL\$'-µµBœNòig³­³%Š§|“íôb˜&8ƒ›!zqˆ8ËPÎxìûbÄ¹Yó4ABnTÊLZò\nP:	RÎåãó¦bÑl•“1Õ7ŒeÈIµ%#+ƒª;ÂuJeÖ»wå”Åìo¥1×şÛàVhæxä—6B‚±!Î ©Ái,.£à€(Œ\"Ptd1	ü·×ı-¨këCU­ ?&‰‰‹Ö(MáQúÇÚ#ë‹ÊşpÈ63Åø¤M¼œ\0Sx°¹a‡GğíÍn<÷ñ‚Ëƒ.YLQm© 2‡tênë.Í¿Z157Y4q¸ªl´‡¢ë±iã1·w—Lìï;Ct®œØª¶Ÿ“Ï³¼\$fš†ík ¹û8;Î–Ø]{âf«¶ıı“’øÒ‹–ÏÈõW@§s›½|dâ«o'R%LÈpuqš!¸Õì[ÒÚšáåE–ŞDƒ‚ T!\$9‡4H+Mg·jÍUÒÄÉ¯\r™lÇÜ'6ÿÙˆ/`ÛZLÍ™Ÿo-³5Jƒ\0mÁÑe³~ÄÉMq2uì=©0\\{1!íãµŞØOû	·î	Ÿ;3?)´.Øên‡§ŠI»LiïÄ­›õn÷ßKwò½œ½æ˜¡Ñ±÷wÕ=dØÚ ¬51¢8yRr›£ˆ‚ÒYf1qõä½!ÂZ¿[?İÛˆ\\7‡IbM³3R|u{ç’ÿ)B³+»Œ]„u&İQBû}@Ğ6`’QÌ3¶/äX¼š“Hi³ùpÙÌ´¥×YıÒ6Î‚dÓïˆşƒ”şÈtÿ(³ä*¬oş1Ïê`åD€ªÒ#oô­Ãúî¨ÚÖ¢c\0ö@êBÜ£Ağ €o\nî€é¦'ÌæM#ın Æé‚#F%¬†DÀhmF°­Â:/Cjd480R«gZ{‡eV¬ppƒZÉ&e‡šHKæ\$MØ*¢H†Ÿâ‘&22é<LJÜŞbAàÎ0Ê,P†xb€Ú5€b„pe(,@èbŠ|=ÊR¥.Mµ\"ÆD„øbVÌm00cj;«Ìö½ô€ogñáp´ğêÈwí iĞ°>ïûÍv±S§óîäÅ°(AÅH4#¼12ò.Öå„4( ÈaNÚğ.¼î1\$îp¶Ú OÎıŸd×®ºìcvÎ13p¸Ãçˆ«É¦\$&€>Ñü°LAqI‘àñà‘¹q¬ÎgÅO\nÂ˜)æ/cÆ?@Åâ‹AŠä¾,o<ÍâîŠ£á©ê=‚¢:pòue 7`Ü¡F<g¦.°¾*ŒÄ±Ğ4\0Â²ÔqÌÄ!.\n608ûCp\ríõL¤âî\0ÇPmm¾Ü&ŒÇ1sÑNÒTÜrY1­’`cÒVp‘É/ˆçcÆc’q&DŞ|¥P|â\$‘ªÿ\$4gÌ›²²Dó'É)¦AĞ\"'ÚT0Tßgb>ÀË*‚ì~,ÿ+òŠÈ#1ÂŠ®bæÁ†@äŒï’`Ş;cæÏñf¦e‡DmgF’j¬’úz×*]0Qc0‘1ñÊø’¸õÇ«MàğÑ…/ÄÖ~#`z‚(¿30w-\r2ÆƒH€âÿbÊlÇµ	g¼/ Â|S)Pú¬“R`VsZqI1¢W6gºUY5ÒZğÑO1ãÇ7“j\"ÇÅ3³ŠsU7Á79Æ,SE5ğ4°Gpã\$âB©o2mø9¢Ç9F#; ŞlÑÀá)\0D\n\nUÏ¥HF1<Ã‚'ƒ?=CMÓİ< ×<óäÙk•*¢AéváÀÖ,\"Êãd:’—@‚úÆ’­£KÅAt'lÌ—Dã4\nÆ“À9´2PâÄ}r§,¦@@ªª®|QÔ4D¢×DâãE1K8PUEŠ­E‘1%`Dh×óƒR\nJş6ø&2Mñ}\$\\\rJfó>(Îî,åIT†“HFf4Îà†F¥N;ÆF°ã:\$†`,4ªUQ—AãÆíÏ´#E´§AÒ]Jñğcxgdş\r€V¹f3?/š8¬ÒgÊÎT…8‡'u„˜H€Ú€B3êÜ\0ª\n€Œ p„ÃÎG€Îò†bK>f+V¯2ì7So=S®ü4JD!B!Â idGndƒĞ^1mös„ìÖ’CÚ4Æßµ\0Ÿ,à#”cI`‡+«FÃ jœÈ`@{Q':dÀ®ä¬ã¤R…>'ZR°N`\$dÀ&bÂV1U¸-æ+#ª§\nóıa5\\Ğ­Mğ²íuM]ÂM]\"ß*?]­k\\õáM%^hD'ƒ‚8sæ1òA[­µ=ÕÌKÑ	&&\n.@†iêrÊÕbÖs¿b#ÓT±çF~L4M\ræ`Ê.dXqo²±¥dq.M0@cã¼‚¤şF\\#Q]&„àÕÔı£b	¢êŠœ§'RJløMöˆ}¦x”ã¼\rì:âÊu§œm,êŞ“âH#á, 	\0t	 š@¦\n`"; break;
		case "ru": $compressed = "%ÌÂ˜) h-D\rAhĞX4móEÑFxƒAfÑ@C#mÃE…¡#«˜”i{… a2‚Êf€A“‘ÕÔZHĞ^GWq†‚õ¢‹h.ahêŞhµh¢)-I¥ÓhyL®%0q ‚)Ì…9h(§‘HôR»–DÖèLÆÑDÌâè)¬Š ‚œˆCˆÈf4†ãÌÔ¸h/èñ¥ı²†Œ‘¯¦±	4&¾µ¤Á’Y9Ú¡LĞQ‘cø4–.…¶CõZ‚J4±­B¡ÑÙ~©¢…º_áwÈâ'%CZè|F{|’Ó3Se„š1¢‹gb3i,„p¤q®»<¹´(ã]H·M”švî—;fâ_ÓÏÕr¦Š7:Í)NÑ ã\$†‰£­\n(ß¾/Ó¬ïšR*BÁ©{º”\$ƒ¤İ³H™m»ÊË@æš|\rºÒƒBPb˜ˆÂĞz4\\=nËˆÍÂèÊfDªqd\nEê«RŸ–±c:Ó¦nòW£j¹tì)‹ã¼ó 4Ñ²ªê‘èÒ*D'íÁtˆ-\n¢\">‘#z£·î(Ø·rD>ÈE/*êÃlºĞL'Ì¬:¢)Èis#ËÍÛï£h[üèM²š/0:,ô,¬,«AH¯hZ¿ˆ¹¼/Léd¿\$ËAO¦K’J3\$gµ\n¢GÈÉ<71—[6Í\$¤:¬¤@.ƒ#/î¹ I³ÌÒƒb©‰-hhUá¡³R|\"›³m:LVRë\"ËPcØ¾4\nO³“Í3<hÔÕ_·íÙAº1=-;uj0ìÛÅ’cTHêÜŠ ŒƒhÒ7£”İo³Hz9'ó«ßFÉ~M»sw7—ƒ³Å¼ß<\\xXƒ@4C(Ì„C@è:˜t…ã¾t8.„…Ãxä3…ã(Üæ9úÈ„K(}Oäb¢º§ê2TŠ©ŠªC'åÀxŒ!òĞÑÊ2œ”h]ª´êÄ8ªB†¹ë¾çm¤v\\¸Æğ#†oæõÄ,Š‡_Ú'!¿r«ñ.#SE¾×XÄÿZbÜ<?‡ÁÕ J2cK‚Lóı\n’ítAÑ/š\r?3ìr~_ ÄÒØ ğnÒhÈ(1 ¾õªŞá×Ê‚e1³MÓ%fÊkÏš¼¶hø±W”·\$Jÿ_F)(@{UŒR\$Iz{°2É¡ß£õ‰fÎ}š\r¶Õ*\r\"F‰ª(Õ––’*×k†uH¸ô¨ÃÓá)¥½ñ &ÉùA;ªèã¥³†g‰é{\"\nèĞ(84´ ¿%äF\n²&WÏ¹X@MùpÂˆL§Ã\",Aˆ©|'¤„E¥B|„Ğª XËqÁ)(„Âg!Œqî›á\nàX{%dØxà:â3‰v*æ¼‘¢«ÂtÅ8EÄÂ«Ÿ™–*«)«åœA…,A2\\¤<¢hE[#nÆMùQ*l (a\n¶Ø‚ÕIÌ‹O\rr”Cî–…ÀÂhøÍ%(z£zÜ()øb+d	2“„„AIBFsQ”++íüA€ ˆ£^ƒeõ´¢ô¨YXâZpY”µ%²M\n2Ÿp­xì“\$èØÛ)9—¡Í©ƒª^ã¼G™\0ø²3×5KB÷‡OäG=D@]eÁ?8ç­ÍÉ¼wKªjêEÆ+9ª¢'•GÇ”Ÿ+€ rJ-Q”‡`DÔœã/¦Á†¶r®½	\">8í]ä?Ò·\n_x¾=Ä6T+èœ›ÌÑ’’å±ŒĞ4à,q~,ú’*§cY›.sy\$DéJÙ˜'XA‚àµèZ`¡¢ñÿRš#DÍÙÕ¢É±»\n4Ñ*5 •Èz34R’‚P„úBñ\\=/uPH«L\$MĞU9œ«*ÑÜ‰cÔaÃQµ«R¨ıM¤uB“U2eUI…,«%’­µ’î`'Ùw”DÍ0(xN®*ì«_îQr+*k<ÌäÆjD˜?Yş¸\\{Öƒ0€äÉçQ2{GYæ.IÈf¢)šCò>h–RÊÙk/f,Íš³vrÎÙíh\r	¢4`^xn!Ğ4Ü Ôİ‚œ“¥ğ›Y”b#æš	š4uÎAåDbá2xÄùô£6*UÓ'±6­ìWyiİ9Ğš÷r\0XâĞNæzG\$Í;Í/w¦…à¤6½–2æ`Ì™£6gè;³Æ}gšCh­2‡€èÑƒÅhíFf\r–h!!?P7¤„Í:z_ÍŒÕ´¤Ieşç’23Ôı†%¢*#ã9Wˆ%PÙ\$h‡\nı«’[dÆPæëÕ5E¡VAÔµ\r½iI(ÖF¢^è–-‘'ñOØ2¡aKf,Tu,æŞ¹{b¸ƒ&0^+!™w•+Ñ|6pJ3&²‘‹Aá=ó©H8u&ïbÊ#‘ÑoØd,¡M–Y{ÙG¢xŒ³”D&v9l':Uª  ”–‡èCñûú¥–j¤ÃV#8±^†¹Êş‡J4O¹pÙVr‘ŠEÄ~q3Ô‘|™/JMÔsĞŸ[‘È\rcW4ğÌ×ÕuÆÏ9\r2q¥:£bF£uvÜ-\$’¦x]ÚYŞÖgbxóh»¹ÏßÖ²ÏYÍùf\r™JaL)`[R©©³kOkZ¦ÖÉ¦a#EA	²™ò&{XO¾™ºÚzs®ãÂ; ¶¢9ôÚ“7T6…ÕÊšx­zğóÔÑF¶e[Ô_všy\r*O¨ıarp‹”‚åbéÿbnKiÜ5fğ;	¼NJ¯:¦¢â[rc²³V*vÆš«W@\n)¨¼€O\naR®ø\\Z`¡vš(”f¬¤\nÅ%EN‡um#¨¡¥Ú‘µšD_ú¶c±­ò>§å³èî”¤¥¹Ù V*ä­¢Ú¤’Ö9áœ{˜¨Üt”ÁÒá„2ÊbŒ\0Œ‚¯<lTG<[)5*ÅF‚ŸÒ|’Ê/lõ£,¾ç'8\nsPEÑGI³‹s¯ÍİôÊSît=	möHG/…3‰H•±s%TÏ£ø“#A½ÄøÁF³,ò+§Ü®5h_q÷ÙxG²–°/ŠáI·©^?‘Ã¿ø4g\"“ä¢N¶±¿)œAoD•Ú¨,b‡¡\nL¢šÍ\0HşÅ\$AÀJIlp¯üP,ÚcÉL#‰Q\nÌP\0ÍÏÖAIè&JŞÓÈğÆ¥Ä/ÊpmH€\$ZƒL^zÅä4ëØK¢ÊIŞ=  	\0 İílìH‡ú,©öWf® DÆ9Ği Æ@¯r Ì.—hæö¬¤@O€¥-CŠä\$pœ+Gş œîPˆğˆ#f€/ê(PÈz\":}¢DSíÂ¾\"'Ş¦H\\`Æe¬ \r\0Ş„ª4\rhGzk²7éd¤tU¥°22JéŒîCC˜q0«Ï†V'0ƒEò÷N\$vP²¡fÀ\0	 Ü\r\r èšÀÌ@Ş\r¦ğ%ç8ƒ(\\ˆë¯Àúñb;0¹Œ\\›Å&ZÁLÚˆ†o-€åXÚmìıXENúÓ,‚÷„P[	ì€IN_DtÚOô)Z-'v-§ßwçVG	RVÎì-¥µ‘LQP§@@ò\"+…g ˜¢®\"p‹,¹0'âRæ¸xI<û¨š*ğT--Ï˜³DØä ¨\n€‚`†nhñtådàaâhÑÃØ›¢NÖ	²fA©®†j ÊGJãt®„mÁ`u\"íÆÜm&gí\rƒÉ#A²…ó¤*z¼Q†.j`æ†\0ØÊnzR~†Ò‚†Õ(¢‹)ˆHcR2rš#°>\$Šm'ĞDæÇ%*îÉ(íÌ ¯’„roN)-Äbjvc¡hc‚–8Éç:'2¿*iÉ’öRE4O«jm/òÊ&CèŸ³-«[ì¯1m%R€\\SŸä„s\nÊÆ®>êÉ©tp…Œ‚<;²nºb\r*B<“¢#àòbà%¨,ôâhõ1F\rĞò¦”©±5pÛ5ÂG%d)\"¾:cæ_ïP+“,5A)d9Sn[D/6e2œ(Fœƒ@JKµ:j[8~Ê¨•\"U;ìq0˜ÅJHÆä¾L)Ê€\"ÔjªÆKÒLLO„O‘èy…^èÜüå	äHDÈ!ä0Tb.3Å..#,”Ã3¡Ap>C\r¦¯8L”%)éÂ’ĞæF±4qHÒ#¨Y,’åÊò¢ÕB4GäDÈC¬5-„¶-°d@²´8.P¥!g»DOK†&ûQf1ã\"‚ô\\oñvzN ÈK°ò§²\\¸AÈ\r1FBÊ5Œ,+LQäı¯ÅgH/ ùd!eÊ–eĞdàI);e¹1#tg)EFÇfQè42ƒ`‚\r€ÎhQP\r\\`Ş\r€ê\r Ü £v‚¨FùÏ“Hd‹Q\0Ü‘PÂB]„ÑîÏGtS\0/DU8²°M´cG“\$pï<ÊÏT†ßSĞU*ó«Gğùî1 õgTé)(ECÌÊ¥tUBk°6²ªñã_ë¤Œ&½-tğ„sCRfà]qò²³HTPFNğ\"O1T&‰·Wò·3u¬¦á#]3[È-,¨òqÆÊuRœ<ÌoT£X¹2¡]ôQ1¢¯^S·^‘'^õó-òÂƒ´O8õ©X3^LŸ3â©Ìö\"S42Œõv.õ®ÃÇ©c¶'+¶CbÓÎï^ÓV9U4{m,d­TCÅ~Q¨GFúãœ\\R‚ã £Ud7ëÄ_Ê²\$C/<¦æÓGœÔ­fìÎ(´NÅJdÙH2¼Pk//<ÔÅ\\Çp5BìSçœÈéAöEe¶3eñŸKª]iNÚ:\"î›¢óô‹G3«°Q	¯»ÈÚ-'Cñ*ú5i_õ×/“ApˆõpÃóqı4Wb±/p°©r/—q6f]á|Æ‹P¨3Ørñ)sO¸BH€†±rv?B÷>”Í¹sw'Nö)q±©v/]sˆV÷-o‘Šn5mw¡u|•7‚M…„€)œ›Ì2Çjïb ×\"'7!ånûò‰«²Gèä€ç,†ÕêsïcµCTY|\$|fíGUáv–Z×	\\5ì>7Ì¥umGÕ“—üüÎ{È¡o·G|V5Õ•è¦â|É\$¨x—DÛ¸\r\\X6²/©mní X„Xi\n©×°ÇÇNd’W)Yå—õa5šØBåƒò!í„ÍÀµ©\$'8Bm¸G†Ò‡Y…%3~ÙCøˆ©ÚD8f‘km2!„æ*‰%2‰±ç‰ønÜøsˆ‡ehxWr7Awz.ƒ¦ ø>ä÷³bXGi…Ø&Šxİ~q³8•sTE}CğIQˆ×‰õµkƒ%ßDW}‰d1SC§ßâAe[-4m‘ÑÑ’6eÙ)‘¥›Ó™Gw:7˜×‰H¥AÑÌ2&ø­[9M’Ù!jı§åv÷H‘åm}ˆ-Ï’Xî(vV©ÙqŠMe5—çè×¹…—vewx^-K0ô\nùWr÷é|«˜„—Vı5ŠHÄı`“i,ân*2Ó-Ö»a,yÀ\"l£œW·-ª`æ¨ò˜¤É]Õ··´“¤ÁUPH:bĞvÙØAÑ£•ƒ°»BÚ¢G?Ar¯\ryÖ²¶ˆò™_RÁ)ùÕ[lo¢7+Ú(<‡ê/E”˜ÿ¡Z;A:|4p‚êiò\r€VSE}(éœ†¬Ï*\$tŸ¡ÄlJH¬ú4ˆå,ò–ÅjxËu/Ğîv{š3â\0ª\nÜÖ“dô¡[òdšo·ù«Qš3šº´Š9,Jn“O?i‘PúÏ'JÜXÃƒ³åÀSóşp¶¶×%•QAy”³ÒÍN³{ey­ÍzIÍ¯ŸzyãtÛ+È¢NlvFGšr.ÎZ+åpC¨¤s‡t\rÓ_íø*udzYµ†–u‡Çº9	g†t6Eg–a\$T4V,7ic‰ ´oD¬w£í?öÈq=G_¸ôPÆã+äwaOT–…¨Ê¢ØšË¹”[¹Ô™|ÎÓ—»­»Å»E\n2E„«“`š(›Ã¸ÈÊØwIr.ù€<Ê;ióEã8‰ôGŒEåì|.Æ*QTü	Nšì:*±sVÁdGËšy,>ÅÅk5X0á>!¡yÀûØ‚4g«wÁ¾€èE\rQÅ×?Mëp%?Æ\0Q†Ö]¨Ún0nsZSúup%YhĞı…bıÓÊmglöÜ`XÛ¦«:*<Ú\rK©Ÿ¥jzmÈÑ#ƒM Yìä@"; break;
		case "sk": $compressed = "%ÌÂ˜(¦Ã]ç(!„@n2œ\ræC	ÈÒl7ÃÌ&ƒ‘…Š¥‰¦Á¤ÚÃP›\rĞè‘ØŞl2›¥±•ˆ¾5›Îqø\$\"r:ˆ\rFQ\0”æBÁá0¸y”Ë%9´9€0Œ†cA¨Øn8‚Š¬Uó\rZv0&Ëã™­†©'È(œa7Œ&¡ø*i3šfRSzi0™\"	ˆë75d%S„tìi‚ŠÑ‹&aK…ÃâqqlNFBN2ÉÔ6¡¿+(;D\rÆš\$¬@a5ÔŒ&ÃIêPc4ĞmF£¤déÇÎ2V,âû=Ì7çg’Ãy®:ÄF›íÃ°‚•0·æ‡IK·šssÂ\"?vÅPÙ¬F³f&fs0‚‹FÓ\rë2%?£ÈÖÍ#:ÌµÓşÑŒ)ˆ´±©Bô¦¢C\"\$ (a\0Ğ2hÂB(IÒÌ6¦(Ê95Š Ar7nÓh5¨£š’Ÿ)ŠxÒ¨ªc*Bb‹4Büˆ‰B¥!ÎÀÂ‚ŠC*>şŒc(!0I@äˆ Í£2#Œ£xÚ2\"<ª+xÚƒEi¨ä\nxê²,ËBÔ›BD@ŒP›1BÏÌH4bP9½oÀ*KE¸2´%Pi‹h# ÚÁEpÂ'\rÈ!^VÈ„d\"“ü,¢C,cÈá`@!ÈàÊ3¡Ğ:ƒ€æáxïa…ÌM6ˆAr3…ëh^8Iã˜î…ŒxD£Ì¸Â1„Ì…µNÌã|ŠËœŒ<ã\$”ü‹C|ş½o„Ê:·(B€ıLmšy?¹#Xë~RÉâ\$4&ìJìí&h“š5¿\"²*í-›òŒ\0Ä½€N1cƒÎ=Œãn#´ƒ†!t8£¹B\\Ä˜’Õ0:¸¡\0“MNi8g£\"\\˜0pò&7\rî<8]lÈŒ:Ã[+#>z3·ìD	„ÌMØ\rc Êœ¦é¬xÌ­ ÈçIÒ¤8K‚bL4“îT²bŠâÔÆ¥­D™hĞ‰Á£*`51Œs ºŠbˆ™QK6 =/Ã¢\\‹3#«ÔÌ¿x-Û\nPõÎ#ÕûDÁÓVtòËúx9õ%HÛŠ}ŒTÂ½ê'µåcKPQ,«wC—±¦±¦´*¢ˆÂ¢4BHÛ\rî¢(ñê@o0óà†\"H7lü×UI¯¨Áf¨Öc\r±ªRÛn76ã’:<Ü—2CZ[Şƒ1€¬õüƒär·_¡F\$!hÜ‚ÈkI»¤)Q ŞMÍb%GÀ³3ÓfQ ‰0‚(ı’VK¨lL¬ ¢ğÌá\$!<2(UsÑ!f7‡Àš³¨Àƒ™Ú5®AI(u,U‘m!D¢3”ÅcëœP\\aÈ­‡b†°˜+\"R0ÙJDx’[…ÔL.\$f'–ˆ¢C¢™‚gJ,9´f\"á5‹ÄJ0ØÄE£\"•ƒñ%šÈœÒ#tRc+„Hg\rTœ‚6B	†U\nFNê1‘.ƒÚnr\"IÌ²–v+\$ÔÊÇEaÕY+D<ÏUÂºWŠù`,%ˆ±”âÉYk45‚ğÈÿËHiëX)æË e€¤hš1zKƒQID\n!ÿ¢“*|\rØaVQHšÃğä0­Eµ§êA;<êğ“!RàĞò{!Ï–kŠ²Ÿl¯Vêå]«Õ~°VwXªj\\¬ ä³síì˜Í@Üµ–ÃÒÁ~•)“2ÓÅ…£+#Uç\"äd•¦Uæs¡ÒQ~ÎçÔTAAåƒAfˆ[ÉAoä:o¾TfÃHÌKe‡Á¤\"‰¹‰­ €›/TÜD‘´4NNğº\"©M’\r&Íyƒ‚¶)p\$Ğì¿T´¸Îš\"ˆŒPÊb„È^ ê™Xd&%˜‚Œ\nQ\"Eªu\"eÉ€g®s:£³ŠŠ,*%¤¾½Š“NDg=.›‰=Š5:³VÒšäR¢ÏBQêcéÍ¤dq\\Œ\\\$âĞ²*ÊhyÕØ0IÊËÑ2Ó]#Xk& €!…0¤§Ä4:\$¥ºE¾š“!“„\"_%´µì^¾¢HI‰A*¤Hì&H*ĞîåvaÅš|£Ä/W±D2³…BDâÌA7 ’šF#¢sšñ.G@‰“£êo\"ˆ •2æ×§µ!¤i*6Å¨Åf£Ä]'¼\0Â¢¨]÷µ~Ÿ›ˆY‚PP=^ûâÑŒSI((Î\0†xo+ˆmlõ|–zA	±k-×uÆ¸ø‚IûêvĞ_&CjFĞ=¸LA½”Œè\$ÏQŠÉàÛH\"mµ¤„!‡[W\$ÃY7!”W#bl%:VPfÜÜ‡SvoZËĞÎn˜ş±Sä´B*,¨83ó BZvŒ‘Öì.›Ã‚âú™´\0ÒE	äŸ\r• \" B2ñÎLô9éı »I{¹KÍ\"{S•C P(KY;¦4KêÁÂd ÙS„	«úªtN¬<½£Öî£„¨(0Ôg„ˆ;¥¥½”4ŠÃÑˆG ê¥TbFYƒU²Â\n ä\rÜÎ¿n`Ãˆ‡,í2ÑÔYÈq{\\È£2ï ,ÇÌ„ı™ygvïšìP¯ã>y‰¬f‰‡Sˆ+°g´5Á·SQo§Fv¡5NRFZ!¼m»ŞgAV¸Â“/›åÅƒòÎĞùÌdJšÙÛbÕÎğèĞº dD¡¨3h:,8\"Ú`ó†<ÌoªVi,¢èì3ş™Iyuu\\õ£>ÀŒ0—UÕ‰ı±7ó„WsY'nEgğÙrºDÜ™š™Ê”eÀ’“êï{=’šÊDêZaò}i(@¨BH!òL9ˆ*†·§,²İ5±²hª<¬L|•f>i%økdu2M™gì	Ë}‹.NJ*×=<š4²³[üLLwS7ÎŠÅv}ì–ºòd¿ü?‹V>>½.)Bxéóëƒ=÷ßN\nû‚‚BˆÄQ_·¤4V3òö`m;UxĞ˜«åœ 6Ôú`Aûªúdÿ®Zcé~8àôŠë¬Áø%j]\0R“‰œ®Ğ\0Ïæ@„fkæäS`èöƒJdâî#Œâ'¢–_fvfzIíÌ4ì 6\rxó„x©¯6µä¦Ë*l\$ÌEö)L’}#lè&‚ÄPR¥îâ\n`…côIã2æ\"Äô¤¬^%æÛ\"x\r/LAÄ\n. GæjdÌ]+tyã22ƒ,=`ì>È'\$à%ëşo/Ğ`ò?‚ô0dGM\"ø¬TÎ¬îålü0öaçÜçê=+ş¯qæ†¦B^!ÍtL­y‚B\nôæĞüıO‘Q2 >¤R{Q,.Í;§º9@!Ô- ŞÓ¦„²Š\\plb.NáŒ(Âú\nBòlHvÊ@Èa.mg.­åcZ‘ˆíòhæ’.®‚)ê@ı°ıiİâæèâ``‚\r‹ç@ĞMgüí\0Úã\0- æÑLÑ&úÀÜmp˜äúÖ¤/1&Â‘JOÇs±\"¥‚b±qM“0í‘= Eo³§jä‡e ‘“|q6|²%“\"‘!q<††käHÊ&_R /R>0edı8×«ºû˜Ù¯œÙçˆ#²<1#%¯%k*ıÈ¢û­šûòe\$’k\$âQ%0å'JéÏß'ÏäÌÈêêøëLÖ¯‹\"1(á«¹)ëW*,Ôë’©%R8™Ò´ëe+£±*²,rò²?N”\ràÔa‚à!Æ¦&òà¿mJª^¦+¼'Šš%l†Ö&øå¢äd%f3.a|aŠ «\remª'Ö¯Šf'†Ä€)ÏËº0N„=\0?«.ÜÅ2òÛD|*,º\$›*³,Áé®Ÿ1#Ä‹‘RbáÍ,îe†\\æ&d‹¯,!{ne*±ïªé8S{-\r‹-Sñg\\ÊNd,GšßÃÏÎ*í{§˜7s©!Q­#¥;‰Õ\"³–ÔQ=\rCÂ=lÍ<C2ìsÖyÇ8Ç1Š@fdƒæ\\	b<ÅÜ®£ÈN/PFn¯‚ôAÆ(n²Bxr…:Ò%Ô\$g‹\$³¿´#&r!-3Í<¢'€Ìjş`t:·‚x­ˆØÔ=DDïD’E&fÑ\0ì#³»³M€Öy#\"‹+<\ng&4w<’/´G4„ÛR7B°öû%H'•E“ŞR´‘J&^TÒUG²Y±\0/80ãIÅşfÜ{bâfòìôy:ññÔÒD±EIq;<ß±CH=C‡N'ÍNÒîNé8”Ù8ÒÄQu\0S²Á;ôÀíNçQ½9•DnâídW9ÔÌm5MäˆIóÃ>C>N/”ÄîÕAõTéTB×*³uBNÕW%Tñ-h\r<3>h_\$âhc‚ÜtF¿3á@‹¶¸>¾dªG@*°_ÿ@¯¶âp!(õ \rÔ@yYM¡)Æb#.3&>J Ø'\$Ö\nµŒ9õ“ƒœloŠ##´¢`òwò’\rÈL Øcè\r Ö6cX6ËÖ£°'%d7\"Ã„J£YLSQÂ™2*•2cÎ;¢Üi~åŠ”\n ¨ÀZşø¶±Ë%²—%àÛ\rp[§§dE'àûÖTı6FE–K)R{e3j`BSÂ(\"ÏÒ†š3ôF3H6¢6. ê<¥Sæ{%c„¦LÆ.H*”ŒO3¤ci°Ö#ğ\\;]ƒØ=Í6)'4&”.öÄ°¢§ƒò\ns±6‚\$´ã™ÎšpÎZ½öì:±?Tî.kbOíÖyñ62­<\rÆq<qrsÆ˜¬“?ñ3‘ûKQKqã•'#]	ƒøåW+oã\"=7®Ä.el–Ôg`#ÇJíø'»mWf'3Ç3Q¶3M&¥Å6DŠ@¤ö·Sğ˜à át4â\rO°ä;c>\"V\r€óW‘kã>]'{p“lp-J&MNõj“nÜÔL3&erjšk÷rcğ3  R`Ü´B¢b£´İDœ ¨>"; break;
		case "sl": $compressed = "%ÌÂ˜(œeMç#)´@n0›\rìUñ¤èi'CyĞÊk2‹ ÆQØÊÄFšŒ\"	1°Òk7œÎ‘˜Üv?5B§2ˆ‰5åfèA¼Å2’dB\0PÀb2£a¸àr\n*œ!f¸ÒÅPšãs¤SËY¦Pa¯ÁP³IœÓ6A¬uÃ)²DU†,ÅjAÚÌNŒS#IDY7Dƒšoµ8ca”Îe9ˆ#‚©Â5i:\r:¥s;\")šW6Çg^]áæÑ°Ôu5ZHd¨İ96Ùö[MÉºY…±ÇæV|­ÜÎ\n\$ŒY«˜”e=Kë­™ŠÌU7ÍÆó¿8Êr9BçÑºá„ç2ôy™ÏJò&cƒì9èXÈ‘\nˆæ4¡cHò+ˆ²2¨ƒ:V7ŒˆÌ0¦°@¾hâƒ¨íjT‘¥<Î R~:¨st· ¬CÂK¸Â9+ÀPš†\"‘è2ãhÊ:IDz)µhó’´Hò¼5¼jÚº¯¬,Ä2Ræ‰GõÁ#JTÃ ’à¨ÙHƒ332±h‚2\r«»ß\r?o[úÿ¡i˜Â1Œm7áVÓ¾¯¸@;¢ÃC#?-P\n9px•¶C(Ì„C@è:˜t…ã½L7“ªˆ9ÈXÎÂ|9À0^'aò†9£26£cHŞ7xÂ\$NÈÄ÷£\nÓNB€Ş¡\"ˆÀô3¶c Ä7¬ëZ\n/v\\À)ÛÒ3p­ìèÈƒ\rğõ½:HàP¯«Ô\"\nÃ#H:7ÀA}\rMmû|ßcNßwjÎ\rƒ€Ê1B Ò8B\\‹\n5£“¨…ƒ,ÚÌ+I2P2Ë‚sSCê6&y(Ø:Ë–U˜Ã«Ò1ÌÒà´2C­«»P³\riÈä˜%Ë<ú4Í€T\rC~F	b-ˆƒxÙjÍÊ\n‘”8Ù>j6\r\\„cà¬(N¦(‰‹˜È¶C›—%Ü·=[—\"s#²n\n©–JÍ ƒGå!©]ô=KK«@Ú)Š88,K:>“\rÜ¦²3ÃÈª;\rñ»³ÒFü(éÃÜ+í¸\"\\e€\r.Öf¡#ªdRõÊG”3¶cÍ‹c¤]èævÌº¨gCíuEÍ^Ïê„XA\n{}Ç½Ü£Â<7AvæØ<„êe˜Ó ÉGj(Ì3%Ê\"D'Œ“?šƒy˜X¸<šGĞT‚Ì¬\"ìúrH€¡…§®†UPu#À 9‚”f“9+wL8°D¡é4*ø9E¡Sšª=è81¾ ÒÇaj—2d1M©Õ>¨U¥Tê¥;*Å\\¬p/?\$@‹¬5n¢ZÁPMö @NKQ6\ra°¥LP`oAÅhõ‡cÖšS{ş#Äˆ&Ÿb=UšµR|<Sâ˜‡ŠqO*D©0wU	Ò\"ªĞä«Õ‹å|ï¦\$«‡–Chp3«˜:=7¸‘J4P0’r€O|c!!„JÏ¼XWn8‹„Šİ#„ÌEÅ(`ÇNrŒl‹ü„0àå2!š7H U¤l°8İ(ÃRh¥¨s)3ÆI}hà†3ò³ØPN(ÈQî¡•œZÈ¸hCS&8¼€ ìò0›!¾\rä‰æ†â‰-Î´›MæpÏYÌŸ^±¡OJ²ÊHˆ9-LåÌ¹2C-y5j‚ %sf…\rÁÂ\r)h¤ĞÈw5Au'PÎ§¥å!š¬¨ûÑH_S<ä#„€ç0¦‚4xZE€ß! A0Z;	“f(\$dD¤„VH’Ÿ\$ä¯N¢´o‰Ä½!‡ÜŠ!I÷TaŒk´“ˆÕöN¦ØI aäÈ‘˜nHnC&¦ÀâÌØf>\$:ÄZBsƒQUğĞ #?é¹.&fvJx¼Â˜Tj†¢Á[êX¡ªõeg!ÅÛCml-ì„ Šì³Ø~tÌçR\$o(áæP­¼&Tz°B1+ÁRx—2ƒŸ¨ö\r4‡\"L«‰À#lß´0všc&K…¶,‡46ó&­9Ä·´qïm086£±5³“Í5¦¸‹BiJNX³5– nÒı8æy27ù:nA.4õƒò^_á26æÈÑ7˜ŠRarÌ&3Y_ÑØv×•18GÈÃo¯¶i™ß2S~[áº¢‡e Z.Ğ\n\nÇ¼ğÅbvâŞ²s}¹Ü'ƒÕZ0€ÊÖœL¦@'`('‡2Lµ@PZ<Æİ“…BøgK;µK6HÁ¤¸Ëë#Ë¬-PäÂ`o7”µ2øA[IBØl*eSs‚X°¬Â#˜É†¡İÊ®šY²òâE¡\$78£4!]ƒ;èéVòn»\rgß:F4êÀj[­ıp_[şŒ\rÔ¤ 7õµ!šjët¨ß¯ÕXJwõ\rœæZölJzoK!%òVŒ¡.b—t¨vTr›¬¬ÖšÖh¯ÈÛ•YçŸ¸ƒJ•’šr\nP „0+úÌ?oÖ¼àà€(y#@E–E—jI–Ñf_À¼¦/ãcSàä]œp£Ã/áWĞeõ\"Ä#°•-®vÇÕ˜\r7E\rÃÌiJ+KŠ­©QXat\$1Ÿ–ò\n;Èêã5¨Dò†p¹Xoå¼]EqÆùŸãá‡éú¸ÚÇ'á‡ ô>_ÈGã†çPnmÈ±Ÿ9\\›ğŠ F«m´ó»¡Ï²±ÑúßE!À7ø¹Ï7÷]åİÂó(ÎR#GtîÄa®†{çpé8sÀ¬>ìN¨?Cê÷¤wşaà«uYğ½½%“Ş‹3UN¤Ìø‡tjDv	4DD}niI¬Oµpª1q`?UºÃİ(„*XˆÚÌHãiH—µ‚€GÊ¨’IİD‘ğÒ™’Êy·`ïL;y­Mİï²Ì´–¡ “LÌ\röÎù0ÄAÊ´3‚)‚OÍ“%Ği1î]­æšAºÈ/f‹´»Ãò¼\n¸ÿ©0w°Ã\nÉÈNËâV‹<L@Ã-\"/°mœ|ÒOrwGVGj¸Ã+ÔlÅÄ»i`Xl–3g -#ÀKøEÃâª.E¤6`ôc¢\\‹'+Ğp\"ÂL½éz+pn/°|K€¬0#Öıí(ÔDñÀ\\Îr„æ&9°˜N@ØÁ%9'šeàÚ}\0Áëî\$cÂÍjXoäX@ÜÃP.”ì>Ğ5\rOr[Ä¶Œ¢àÃ „Ã:Ü°B\$PîÈ±	ä)ge\rp#c`qE0>Q6'÷1\0äŒ2ü\\ºÀ–%ÆÔ9È°<ÆË\0'.#îšçÀ÷.¤áUîSB‹»à×.ÂoO£ñ\02÷1YÀŞaÑ^æñb¢‹¼ï1®©áJ±±{\nÀìo %|„ã€\rd%s°Üÿ‹¢Ö#|Öa3À©ñ³np\nÔ¢ÔÕ#p&F´aÀÆ!\"¶7)0#šµ)Ø7È\0D¢’\"ñğ6p¨:Cvš±ä\r)Õ†g	Ô7BŒ)U ÉVj @‡Š2î¡\\ä6‚ÅÑÀº¡Ö±ä%cZÒMVÆmˆ¿ò!Í]QÉQ¼ZMC0 ÍÌ@”’sG§Tuˆ³'+êı\"?ry¢}íE&±ƒ)²\rr(6\r>ÁÒœ#ï³(ƒó*l²&F(&*XfP“§\"Ã©;\"P\rc\$\ræîûç-²©'pÛ*ç+‘}*¡&òë/±×(2ôÆG\0¨æl\rfpj2[0ñyÒºÅfäÌÄÑµ2ù+,O3 &s@Ös†Õ)Rò–lÑ4\$(£ó*ÓLssRæ#¥Ës\\s³-(ƒï5lb0§/%)“ySW“+#E3ò‡2BÈÖ­|2cì—‰Èg‘zaÄ9†*ƒ(4%–œ‚\"íòÖÓ¯9Ó´©Èõí: ‚e„î¥“®Õm’JorC\$»Q¼ØªÙB_/Ñ8£ã>óá8qÛ0ÑdÙü<S’qE=ãÄ>ÒC¸+-Ñ?(±>D‘>‚şB¯.ğ1&Ô3Bt8…ÑÙ/LÚ&6å¸ZS2J†²Ÿ\"Ì€ìrŞbÒ=.ÈÅÉèh-íço\n>)‘ï­Ñæê)ÍHAÔwH’”Åã@]¢Eå†»-T\nrà@C‚_ËF´¯´œ3/ìHî@Q\$ùÂWGôÆ5´Ë§HÔÄÿÑmLÎÅL%Ş“¤Ö¤\r€V‹sòŸrË,z&<»BDË~w'vYj@\n ¨ÀZ¿6ÃP‚şt'L1ŠmNùSºçTÒì®ÇF¿D(êˆçÏ'SÑ£SQªÏÒ!®¸;eƒŒÒGÄ0\r ÌÚ\0¥Óg3PƒJ£Ê¨Õl0‚\$Ì<!	İ	âïYD¸1‚DÎ+pWcğ>†¨ÎU*:ä mlÚƒE †/²6LM¸Ü0*3°œ\rdØ³ìC]uP\\¬éğ6Í/&ìÚuï]‘‡•Oc:4#(2Ó¶9Ñz\"äêr«^J@]Ô,À’hO|²„95l‹€ĞÑ°PÇk%PKK\$FcÂ_PMB:DÉ\$\$:ÅÑè)â`¬OàêF,¨v´¬ş«,À‚/pi¥¤-cª,õÜ\$‹>ÕLXß¦x§@otRÀÌ,µöÕJØ@îÒä¸0\r–CÂ4ù¤h¼pn\$€"; break;
		case "sr": $compressed = "%ÌÂ˜) ¡h.ÚŠi µ4¶Š	 ¾ŠÃÚ¨|EzĞ\\4SÖŠ\r¢h/ãP¥ğºŠHÖPöŠn‰¯šv„Î0™GÖšÖ h¡ä\r\nâ)ŒE¨ÑÈ„Š:%9¥Í¥>/©Íé‘ÙM}ŒH×á`(`1ÆƒQ°Üp9ƒC£\nD¢?!¥GÊâË:™® ÕÚ'°a%eœ•£|¿à×ºZÎ—B„Á’1¥¾,°h,epºÜx¼ È Ê6†Ák¿è´˜Kås=Ö‹&ó¨€Ğa;Dãx€àr4&Ã)œÊs9§SÂtå\rÁĞÂbêVáÄ<—LA½tŸtÏáÁØá–}?“7¦‰\$š!Å«äŠ=¤Ş‘?\$Û7	\$£·É¢m\nn@Ò7è3\\Ô²êAÙŒ0ÅÒò¯¯‰øÙ\n£pÖæãp@2CŞ9%Â#¾óŒ#›”2\rî»–7ˆ#¸8GrHá c¼v2+dâ.Ç6¨Š8ÎEÌ+\"«B­Azˆ§E¢<ŠEíCì¦êÂ¶Æ-ØÆ¨©ª\"•#zÒ+dŒB´±j{Ü^A©ìB£6È1DLİ0ÊB—È19Cš²ƒhÒuQ\nB‘–<º©6°;n¾N¤W.\$ë6ÏÃj‡ É²u,håJh4mBxÆÏ’¼ÔWÈ1?Q*ÓU6hQàıNöeH÷BÈ6ÃqÀA\"HÎd’9Érh@0Œc®9Ãc=ÏoÇã‚åãKÄâI#(JCÈåô4C(Ì„C@è:˜t…ã¾\$6İ»Gc8^2Á|9Ê2˜^+ğÛ¹PØÍ®øÒ7Áà^0‡Íjv…µ)¤[;Êèš‹*–UE9Ó0•Ë½ÔmC\0\$­0‰±ïëT£zi Qéğ“h3ÈS|—Êï³\$ŒÙÖH®0CuÚ‚„£\"\"Õ>¨¶íéÉ¹íÙÎâ¨[‚ô£§J¥—õ}n£»#.ƒ² ¥6bø†Sâ\"`Ãê6I#°Â6£,=›µDƒr?FÊBG ùÅæŠ€†@ºPòzåÕ0Éb\"Ï\"}?&àÍ¬­F|‘2Ğ½9iVF[_’u5H¦ó•4ñˆß­×YèEŞú¼š²KuºU¯B*®¤ÕÃˆ™-Jí„ÅcWê‹€—\0R±=‡Ô˜´çĞÔªÂ\$¬ñ2¬tçˆÔ(˜ÚµaHò\r!}B`ÂAAxÕ…AP%›‘¶óÏêÉ+‰\\ä(A…3êàhOB\$+¤èÏÇ”UŒSWäíÑÂØXØ\rCµw¦\$Ó3†¦BZhDD¨…Ÿ\râs:6E`ĞêÒKd¬:VÒ¹Ñ³hA„<³&hK£sÁ\r˜`Òã0eÀøEÄ7Cš=<‡œêH\0@Ñ¸n‡*.Hˆ¸CÁà\rË±˜Hr_K\0\nsÈáEÎÁd8fÁ±n•±<D–jØ\n¼æ²ĞÜA\0u’aÕt®°ÌæÁ\0l\rá\r‡6\0”°!œ0Çøşİàn§€0RVÚÁ(%Fİ”Ö{*O±.\n‡†V¥ŠìC€mL”pÀ•\r!‘o0#ŒÁX;	al5‡±&Åg3Liô‰\"ƒ£/c ˆOö\\‡#Ù[‡èŒ¡«ndÖi„uçáG(Â,‘E³`¤\$'	–*”ä¸&¤Á8û!_ÈÜ<\0ÒÁR£`sÁ„0¦Ã˜ƒìQ‹äp˜Ëc²BIIJÉBHmP6±Àéä5M^í¸íEĞÂÙJNGº§%WÏË\"ŸJæT“bBEÊÅ!»2\"°èú±Td>mƒ”º(0Ô6À@PpG~¦¶àÂ©:J–¬‚[×éu/²õ<Gf»@ÃSA\0c¦84¹ù,°\rÚÆµd,øl˜áLL„JJ‚ø¦ŸÙ! €(€ S­dN`€€R™ëœ&'-Ú3zK£ n§Á€Î:ªsÎ‰Ó:¡•·\$ÀäÁäHëæ¾†ğïu\nÙ0(É­Mt/n¼.kÕÕ2“°¾ƒšO]@‚?&Rƒ„Ë_l~¶àîxÃh‹±İ…WóÃeCšHW„^D,„‚S\nAü&P\\DVY|O(QcVrÉH[	0‚R·†a‚‰0ôøŒš·5(¿¶ôşƒ-é+åÄ‹faİ±¬\")X£¡ %ænÔy7\0 ’@ÃÌ“®íF9UØ`¡ÅĞÆ\0@‘Ğmœ”õo_dlåÒB²—i'lN¦\n*X0VĞ'…0©kaC²ÂãC\"-#\"ÿ›ú}xz3Ø.•¶Fµ©Ô›7²È,šÊ”QØT¦\rHe³êu¦À–F ¦QK(²\0—3‹‚Q±Ü—LUw†(î›öË÷H%ô‚¥·!¹·š”¹—¶_Ì9X9”x|ˆ«ÔÆ¯ˆL™b•xÑ ¡zš@‡cìúĞ0O	À€*…\0ˆB E·”h¥äeh–K1À(ÖÁá`\n@VÚ\"„À‹¸wJÜ¥-ö¨DAFÉC¸!{Â³…x,´¡,,nÀ˜,-DÏc½THÅ½¨f¯å;µÓi@Û˜8¬ZòÆÉQãÖ%VÖ¦±3üÅ£ó5û^6i³…\nQ‘väYÓY¸:Lñ¡Î\r BkŸÚKvd¶'‚ÅfpÍ–9äúx-\nDê°.ô~B	W9YW\r>:³ñG&Ò¥kCM¤iöI& *.n¤BŠh:ÍlØ7í­·Ç9å_Q\"®AF†(®k8Ç’ˆL¯ˆ¿z+O+âööDKĞ{¶(·Jı\0PS\r!éÑGJ•2İS§Ræ]H‹¿Ñ²	½ŠİCœè,vh2±ÀæDTÅ&4¿âÒûÎB¤‡}YÙIéqÒ¡İeV<8-ŸjŠl\$†êìt.ÆÂ\ráµÑ‘÷‹Œ#X€íiî~w¿\rù>qc@S3¬A‡oñ4wzÙeÙ¢Làjì`Ö  †`¯˜³0\ro(Mƒyâ”ÿM>ä®0Où\0ºûåìöÀÄ%ÏÂFšÌâXd<V.Â\$çPë~ú«rT-6‰‰…hé¥díÀ\n€‚`¸ù¤Œm”\\D”¬<¨zd­§ºé#İf–î†ÜàA\nƒx‚&ñ\$Ãf²‡%~6¤ğÂªîBÊš‚ÆV¢–…ªØ(&\0n†Ÿ‹ZåD( \\(…lZ2É¤&‰ªÄPÖPÁ\0‚pÜ¦Ük*,î’kpè@lzï*;PùñR•Qqßï×å‚¿ĞÒO«Bß«ŒÃªŞ,H°Ò¡8¢]Š¬ñ)É§ñ°Úqï‚ÊÃÑq+0ÿ\rQyãc½¦ÉğUĞÓ1]qJõñªDc	|Ø\$tï!àK„+Çü,%Jû¯x^mI\">ŠÈxz#bV°ö%ÆÛœ¬ÎNcÔ{¯D%ZYäà*¼M£°€Bˆ#Ab®%X‹E~ä§Ä}\r–Ï1övbâ(îKuÍôx-ø'†Pñh/ho êÂLãîœï²C	¤Øv0¢¥`T‚*ò‚’“\nĞõãlVD&(­?¢fğ¯Œ‹˜àS~g‚{ª'\$ @£ô=R6Nh¸øÃ~Ï2Z²ûj)²‰÷+/<êJ/(±)ñ–+rÆ‰ñÇ'Î#H5(ìáÍ¬‰¯´…ç!(°5y\\àÅÁ±R„Ñ\\‚0Ò¢£„t	\0003OĞÏ¶­\"/0ÎæA \$clçï¶v\$Ò\"Ì0¯ÊäOĞñ®¹,ä6\"ÖpcålüÅ€E²\r€ÎGeì\rÈ‡@\r©& ÊÖAG¶?GFQ+’Êjò\rÃtáÅ‰ëu(R¼fòŠøòÃÓ”è³›)Œ>Scß*3’çÎºèÓœ}“´ÙN‚X3À­N½,Æo-+hªÆSØérÁ;Á¡>(FøÒŞçÍ+3ñ;M5o*•0p?Ô\r;¢›q\$ÊĞ?Q;‹XøÅ‹°í ˆÒÃ”0´!Ô\$gÆÇt+rÓCYAT\0007ˆd{Š1D¾=ñCD¢1…)*Gy/„´vÍ>o`ìB™GÌ?0G²‡=³SÒHtw\0B“-ÓÊÿî å&,ƒãbîJô´Vã8n1x\n¢„ôkˆ›5¢`Æ\$4²,GÚæ¢Äï¥¤n¬<?/Û6* ÿñY‡‘Agç+Œ\\«ä&yÄB¶Ç<\"2*”0”°éô—OT‰G ÏëM…¨·RØYä?'nlÿgƒÎæ¦­\"º‚4}=Ôƒ0J7Ô}:4€¸õTúô }âLRç¦µD®BûV‡‚(‡î?9óé(Õlã§|‡ÂcTô“U5{Xğê>óõJ+Œš²?#~‡µ\$PhßO½±Xa&ãn…\"ó„Mc\"æp­k_W1\0ê1²&†€jÈcAÎ/U³ë@¡¡^´=Au…/4è5ùAõı<•i?µ¨ıc‡T|N7&!ÿTÜ‚0u£|Ó.®3ˆ3ŒGa§XuÖ2D66ëV(ìÉPi–#2#ÏÂ,Æ´<p®\n†õñX•˜†ÂwŒIcN³ZfÁfT5õ—V¯Z«€ˆ\n‰-¦å×5‚Sfs¥U6_VràÙV1¢p…6í.z±µLâS\0°8Ä‚ÀÆ8[ó°P—\0ÀËÄ;l§>¤ëÁlÖ\rvÛlŒÏ”%À‚s…¼À6ë05–UéMP7YT×)w	Z6JV\$3qÄ¶uV¬p'Wrá¡3çĞQ5›[è\noÇç\"ş#w\n€U˜/Pqu-göqo(×ajSùrA ±¥V°Ò†[8UšˆÌŠD3E(r1Féd¶,\$ñng+ƒH0·y‚hà4FA× µ•zmõb·«EcİLG_â¹\n#\\Æ“|Ñ0m®g|P°¢¦ËEqEF´OÒ8éçDÌ{P½~ò–1ò›FêÇ¢[\0©€\r€VæøLäé4ò\"±V1´Ò¡%ÀŒÖˆ¼ËË\0¾„l\n ¨ÀZ	,¦C‘gÕMdòô/×p¡…¢4¼²£Ñ?FXXİF‹€Ì„Îúk¹DQûE0ÉşŠ\"	 ŞÊ`ÍA ”â&ÒC& Ø*æ×\\àî¸®œ(.¸‡3\r‚Z+*rüğÂ0¬…%kÏ(q/âÙ4ôWäğä\"}e~ş¢‡Ñ% î+Rîk×®øõ¸S-±QÙ\r,™MÈŠÉ¨&£cO³’IW°6\nE†Ñß-R¶B™+öi”93S\"«“„®v´ƒ&o-gèPµujÇu^G¨{xÛ%ä.Ù5/ÅJÃo/kbt…S|³^õÇ°âÔ]5óHıî¾pr±1™§dYáA1À@¬]\0ê¯ÉŠ'#•ğÖ2Ãã\$¬4îÄZ|#@ÜÎğƒs‘c)¤z‚xæÌQ’“—ë\\=ÊÈëtI9™—9üEè‚6™<Jï0\ríŒïÀtUöM€€ãg‚oø*‰ˆèià"; break;
		case "sv": $compressed = "%ÌÂ˜(ˆe:ì5)È@i7¢	È 6EL†Ôàp&Ã)¸\\\n\$0ÖÆs™Ò8t‘›!‡CtrZo9I\rb’%9¤äi–C7áñ,œX\nFC1 Ôl7ADqÚznœ‡“”ä\na¡!ÆC¬zk³ÁSƒI a6‰&ã<¼Âb2›\$‡)9HÊdºÙŒ7£q˜ß}Æ_D(­šND¶š0è†Hàr4¨·k4†U0!1ã„n%”(Æ‰ì:]€ÁIdå3†o¼ß\ræ3D†pt9ÏuQNYË‰Ê¸!É§²İş÷)g*G\\~–~k­×kæ@Q<×_„™°9}MüÂs£KeFCV– ‰#	Sğ7'\"N++ãc7\"QH°\n0Â;(é”Ù\rÀäš„\n†¢Á‰Ü¤²l8Â“Bpê6«2ÔÅnˆ&`¦:Júú³ˆHƒj:E.Pì³=8Ê7Å±ÀÒé)hÊ6ºK4†³«Šô.Í¦£hÜ	KÅí»ï.1ì’ \n0Û¤¨J 6L£s:­Œƒj Ò¦fÿ)bc`ê—F‰Œ#5Ï²•AÄğ	mÀ¡p@#ƒCœ3¡ĞÕ˜t…ã½D\"³°ÜË'8^’…íèæ9ğ(^(ğ›>1Ã”Ö˜\rãpxŒ!ôƒSbúB°Ò9¦ÑÀê5ƒªÎ´¬\rƒnÀ¯6 ÈØÃÌR< ƒĞ+Kë6¨¸Ä<¢@MÒ]h’\n%ô´\n‹ zE“mÎ ĞrCSe§mdrR\rs’øé%Ë62JÃ“edØƒP#£u 4×±p‚3Œîrû^KbšTô%Ršğ6H›Åbù\\O‰ˆC.B¯xPÏ|£Àé/a†BˆZ|öch¿Û˜×çN¢&£\\‘5¬zĞK#é«Êß-%ªQ#ÆÃ1;‚8’{§·»`Ñ·L4Pç¶ÍsC@Ñ\$\"Î)PsºÎ)Œ£\\†¤ÅÂ/ 	#há—º\"(ñÇ¬Y€§¸/ÍÂò\"N–ğÅÊÖ-Ğ¥\r£ª[IŒ5«hÃpj(92ƒÍ`¤ô¥j!×©Ïi½˜}©H‡€İ‘Ò)\n(‹r‡9%#–8!”ÁúSÌ-7Rå–:'\0VX³³	â|áÃ4S¤âdÊPx»N\r¨bøNÕxØ<Œz{d¥ÎtfÁa¦ÁÈä‹bv‚ÎmC¤]S(0\\B3ï~\"•ù¿– _Ãú\"i½8®`å\0C1§€°µ Ä‘à°nPfXƒÓj!Qgï­/€Âş`¨9e±¥bÀiB\nupP ¨JHXÉ²6¤Òš’¥–ªaM)Å<¨wT‘	S˜ERªÃp/Šõ«Õf£].øİ†U^Çaš!ÄÈ[V\"\"	õ3 ÄIÂ@uÁÔ2GE ÄˆDQ3j:;C%%\"”TSaÑN©õB¨Õ+‚Ñ}V3Ò\$Rc‚³V®48DZS£¾zE\$†ò/`~!F²H’Ê®“a7f°ãÃ’	ƒœp4°M'\0ìp^€¥\$í\r¢›Sdƒ²ı‡QŞXB•Íz‡#dŠ¿È:_‡\\(°AÇügC™¬.Á˜×’röÚˆKÖ'¬€È‘Ä&lH˜P	@Ï!Hö`s„çè[B”\n\n\0)|FØ˜´bùƒ	'+ŠA³¥\nÒŒù¡4a¤Å?·(Kˆt/?äNy\nR\$	8O.Ì°ºÎPİÔé#ó®viˆ‘!!(´Á(2ÈzæÊ<LbF\\KOA“Ø\"rHÓÙ¥DŒ˜T\0†ÂFŸ¡¼¸`@åÃKù#ŠåÒ¡gVCá,€%D±BB©¥EÉ•&C„R2ÊO²SiÆ‚¢)\$ƒâ1³%KØ)\ru†\rM©ª‘È¥/¨†È È‚©)É ‚¥Ú~y’™ñFÌ6Š€O\naP¨”æ©{†Ò Ó¥©	[”Úkíhi9Ìm!Òˆ[gi\"Ï°Í¢nC‚›S¤ˆ6Tb8‚ PFGYÇ9rHl¬¿IMf9!ü0ƒ\$d³µjzÉ2s\nÁ\$\"\0ª€D!P\"… ’‚:É¾€€!ğ¤ Aá:ÿàè½‘a^á;	 É’ö!¹.ÚØ^í‚åŸ²\náÙ.bïÜÕ\\ÀáŠ×emEÇ…xJ§K*e>çÑ1!¤9šYv9Ô±,:ê±±Ñrá…¸ä–ôpæ\n;‹\$Í†’ş`Øb0 ¯&½G\0tô¡,'ŸSòbb€c#äİ A·/æp˜FˆâH_kÔŒß@ÂÏšEÈÜœ ÍX;	1k6ÌhxËd2¤^R‡RìR@Sw9Ä”9†€Ş1½U!-İ¹¦²NMMñ/.Ìe¼–öy[1¹š‡d3‘{6Aá°¶2—¬×ÚÄ# (&Å²Ø–Ù‹Äµë^{zØnƒ&6æşH(C9Ú„6×òVÃ²8›‡9.O=ˆ¡Ú¬[p½êĞÒD—RŞM2áS‘ƒÏ@UŠí¨„bp®Û©Òsôõ™°ÊVğ@Aa\"éš{ C98¶Gíà”Â†`j\r²6Mtp^8©“\"«¸‹™H”û ²W&n ç\0WÃ1)Á çà!â|’±rnQÇL©™<´Êòùëg»3W²È÷À:#Æx—æœº®ş“d¸S÷æ±¸“„³OŸÙ³)\$saÌàGnmÔ1iŸ‡†ÅÉ¬¹UBWt'hG¼ÏÊñ%4£xË5ÔxæXö\$nÔæ>Eåe,Åàp|({eĞÅ˜n¶›AĞÔôZ¸¤Q¶9¥h‹å—	;È¬Êƒv¸N@·÷ÓCg5ærçó§“ê¦•èĞ¿¥çŞÚêú§1ë}âYKa·K½ŞşÃ˜“™ğÛ\"’€\\‚›&Û8¥¢X·<Â,ÿ_éÇ(ÑÉ)ŒÖ~ÃÒ}¬¤òú!³„êàĞ”Æ ­\0003Ì(½İÁ`û*õº¶dö\\óšÇ…6i„*LÓmÎ!/„|FÆ¸Àˆ>¯ı\0Ç˜÷î},{Ø/Z\ng?\06öPsÍ:R©õoÌ7p>÷çÀ–fO p(â‘f½îN…Tçdˆç¨pab¬ëîRç.V®xäÂ†¼æ°Ù-–÷©\0000DóĞ–Øğš\"m”.!8çÎæ‘öPõ®¬® Ø«¶~\r|Ÿ¦˜7\$˜„\0003IÆMe%ÂÆ§Mng°\rJ\r‹ÜEhºCƒªD£ä9ÎTQ1\0˜ªpÇf/	†gP´/-{%®0MjØ-ºŸí¾iQ^íPüs%’\\\nL‡\n‘O,7mö[¯*qpA\0QXqDÛZ\$ñpİÏ|É‘L[C`§ßQ€B1Šïí\neHÈCúÏàÒ0i+ª4B.¢ŠO0°¦ö‘¸xP¸÷CQ][JÆc&6ÿ‘ÔÃ\0äÊØpmöÑØd‘Œn#?E¤-ˆJCÖ¦0òJ'Ò‘½qÀp’\nD‘~õ}!G)QÇ-€6ñ!l”ßr/\"%ğ,2€0ó\$C!‹#¢A!²(ÖÒÉfã mœ¨p3O:¢Œ[`Ş#ã\$ò_&#î^hA‚ğ5òrÙ­ôRz0Œì€ÊÔ(jıi²ÚÃĞ-²M¶\"qS\$og\$²¤ÜF9Ñuª%*r«ò™r*ÒÄÜmÿ%’Ñ+ü_\0Ò=‘zHªß²¼È\0ÄACD!/=\0'³.¤¯.é/*4!/Ë)¤ù­0rôÜëj	î3CÙÄÎ\n‚b&dRp£]ñöi€öß°Rã‘àÊ^·‰4eÄàkÇ¸%Êì]-±S;/1/>#O0î›7à!Óu0¨s0âšÙ¤p\r€V\rd¬Pÿ”\"kb‰Ğ66\núí©B&©‰Ê¾À¨«@pºmî5\"O¢.È\0Ò»§+“Lë³„‘sÒ£ãÈ’ƒdút Ôs+vKqÔòŒ¨ºCœm&a0!@c €«©}:Ê˜Éœ!ÒëäZ-eÍë–prâ1i‚%¢Q?äJ&XÔ\$€÷“T!Ó	/gjÂÄ2¯k\rç¨ÈÌÆ1MDÓß2n£‘ÈõËwFïc\$‹FÏa&âaB´kFKåºÏfOó»,°	¯Š|êşŒ>‡àñJÄ¸9ìrY\0¤ç&'¢6=¨í=&`Áív+‚ğI¦`0Ã½@ íEŒTÌXPŠBL\"Q\$LtéFŒætmæö¯íĞJzã YB.(ÄjEN\r@"; break;
		case "ta": $compressed = "%ÌÂ˜)À®J¸è¸:ª†Â‘:º‡ƒ¬¢ğuŒ>8â@#\"°ñ\0 êp6Ì&ALQ\\š…! êøò¹_ FK£hÌâµƒ¯ã3XÒ½.ƒB!PÅt9_¦Ğ`ê™\$RT¡êmq?5MN%ÕurÎ¹@W DS™\n‘„Ââ4ûª;¢Ô(´pP°0Œ†cA¨Øn8ÒUUÉ¼†§_AìØårÂª®Z×.(‹…qg¤ª+S¤¿\\‹+²5¹€I²Xr—„¿¥OÙëŠ8”ê‡¥½ÛÕÕ•z*á\n@â¹{MbkÄäÏë™eu\n_½»ïïQ*AdŞu'c(€ÜoF“±¤Øe3™Nb§¢Nd0<§CA§æ:#Şá4‰ÛR_©0*Fê¹Í)H±\"0a\\X³NB\\â8ÊSš¨´¬[(â\"pl2Ü²…‚Îå•È²Ÿ£qJ´â*{(§©r	*ŠzÆÛE‚°®D´P¸0lbäB›Æ4Ã;B…b¡\")1T2Z(*I†±Š[êB¨Ü5¼ã¸Ü£ä7J@ˆüÀ#æòŒƒ{äó\rã¢“dô8NC˜ï6d‘&Ñ:Ò—4‰’yBÈ9\$ƒ²ÔZ~­:²7«bJ2ĞÜ9#xÜ– òÚºÊ&‹’•	.2\"ÅÊ{„¸©‘¢ê—ULûJÉÑƒ„G íãJJ³Í«.ª\\W+ˆëKiV‘Tjƒ´Ezw2–´éµ	 P)\\š¹J2¦éË6Âc4«D3JÊvS0¯+LË)MºÌm¼¤¢8Ê7£-Ê<İ:a		¬IDZÉ(¦<oĞÛ„Şì¡h®)ªg\\sKÈ9cõ1íS%vGA@«9äŠMÊaô¼6Ò*\r\$2ÚGì¦gD_WûÏ\\1]İ\rË\n4Ÿ	[”E³Üë Îµº=i¤³”M÷[ÂÈ6É“HA:Îï<ô9Ï“ğ@0ŒcåRI»^Ç8S“Ê;/ã¿=/MAC X›èĞ9£0z\r è8aĞ^ü¨\\•ìtÒMƒ8^2Á}\09ĞT ^-ğÛ6<²`Í6\r¯ÍJ7xÂPÌÓtÙ»[zfË³®WÑÕi™_\rÆ‹¬×PäCWµv2¡ºÕ© k—²ÈÛª®3DXÚÍ[çµ-]¤¨ZŠKˆ¦|èü>ç÷¿*8šı+«	_Õå)y¹4x˜¸aA¹&r\n	C\"B]B¹î\0˜šËÜ^\nÑŸ™%ì¶Tq·Vı¡#H\"\nLCP€æ+B:„ŸêH â=ù¡·ä+…KExáÄ†êĞv!°:†WÔïÉ©hxJ4™š\0ŒCpcÌ‚¿s¬Ó`²ñBÀ  †pÎâ;²TÌ`â¸4RV ®c«©“Å9—²‡RÉ!4ÅÚ+‰Ú2‘zÆ„7Qs*†âµ MJqÑÊ©J¼õ²”K,2E™•ÃiÃ`l>ˆ÷@ÆCrI\n!0—Gˆ%KJ‰Ï¸FH´\rãQ¬h9¡™E€‘käŒ¯µ	Â¡\\YSÌe\r­'Äüe›ô–Òà‰7§/!4ÅQï>B\"…6jŞ²R¦<B\"òÏTBÀGjÖ]!Õ\"­fL\nùã°©YæTã\$€½F¨ä¢!JS\$qJÊeHR#aÉ@Ç£¨ú‰MÊES†\nãD¬\nãIg%€­N¦%\"R„¤U JCj}AÑŒBÉj´ÚåLYx=×vø&SãSá\rÌú%4€PDFÖnLgí8!m‹¯î))g†ñM\r¡ÕŠ¸@Âê\\@t°\rµ¦xƒyv®Ü¤8WRÕ0f\r!¥†Z¦‹YóI•…7é(yTòlMº³ÖAZ”ò TJ‘S3„ÿ dûãÃ€äñà€G”7†`Ì	Â-\n8Ï¿„ZúB o=Ä7ACmmáš‚RÒ`splµÅšÇXà{™§è0Sb—}}6? ³Vñ‰u‹‚Ö9m?;‰¢–‹P¤CÄ˜Ï›¯V]¸p@×œÊipaº†ÈØœ)áq)Æ8ç äœ£–s\r…6¹×>èS­l‰j™ÓƒëÒì’m_@–Ä[•ÄrµŞCP‰f¯ØÊÇÅı¹+R}ï,%Ÿ?sÒ‚sÒü-–¯JU)59«–èİ+Mà8—¡j5Úq.-Æ¸÷\"äÜ¨wrí~ò9ÀäçŸT.‚º:PÁõ%•‚†àéWësoP\$ú‚bİjM6QĞKç#uõ2—Ü—(éSÄß'l¡\r+\$g \nòË6÷Ï¸ì#n(h<­²õ¦vñ\$A\0b<¡Á4Ü¦CfÂÉîÍ:K9\$¬ıcoğúf¢X( x&†˜w]¡\n˜_1N¹cC²+”œ0!ê¢ˆ\né¯§è\n\n (eY±Úİ>_uM\$9ìIKfœ/î\0ª°œÔJ€§Ğô£Ø{€e4h:V#æÙ›\\‘\ráßa EÙoÍ\\1j¹f[XÄÇµ~—Óç\\dÒëO›}j·\nÆhn­¿:GC¹ıa£#U·œOŞ†’õ2”€†ÂF%ÆÜ¦Mñ•U±Ûq—%Æh¾hª(ØWÈŒ^s<ÛG*Ñşákš)§¢½XmŒ¾‡^M&Úe’ş½~¢\$ù²''1\\Ë¸î²c=øŒ<\\ŞrXÉÄç¤ˆôÙUóÄD.BæŸTÄ;bñijSÜD\\9xzœË›|¶UjÊ_5z¹H	\$<öÇu“ÃgtşŸ7aíEÉ¬6ÜüXæ®^èLáŒ”§=\n›ññ8Hëõ»hÔ£ÖÒ'!@'…0©ÒÙõ';]+Sõ×¾oŞzD§=1I¨H­ÇK‡¡(E.z!N\"`¢êêµW*†mìî#]M9î!çw³ItÎIÉI+nAŠ­‚\0§&ÁZ’§µ¾„`©©dÄ	\r4eµ7Ÿ“İ#\"szG2umU@g¬®^ÅÅ¢Şe?^8O	À€*…\0ˆB E_¨@Š/ñIùB\rzEg†—îrGŠe‰î,‰^C…hR¢Ô\0 €M`ÄÒÓ‚\0ª\0¡é·e¼fÂvââ¾¯eöZ)„âjhÿ§|AÎ\"yä¥ˆêËÇ°ÌäªE¢Šâ\\uäâI.)i0h]Ï,xO),º„§ÕéVwP•ÈØœÊ\0ÚRY­¶'rò0C	‹ğ•0\\,£/Î+:áãp]bC\nåšªøò°GĞNyêw‡‚¬ xĞ“–hPš›.#)˜§ˆ6¿æ<–ÂĞÖoÂ›\"´áŠ¤§şAl·Ã¬#JüFZ\nÈÑÄ>F0 çª¡\"kÏ0bD\0©K\\N²¯¸!JÜ?„Ö ÎŞFÔ­*Tgf¬#é…*ˆô±¥éÂØ]%h:R¢ÀP\nGq\0æ\r0üƒ~'oÎÓJ{n*Pi@¦\r ô‡Ê°£+V‡À¦£Ş‰M„ÿiàÄ	‚Tºí†‡‹@T`m¬h\rò¦PC‰ÊQ¿ÏHÚÓÂÄ\0’\rÈt±\nmæÇ€ÂµàÂŒ,ÑË¨= Êè~UÎ¬ãğKğöX¢\$RÍCÖØ¯®`Ši\r¢:È?éÈ¢àÜºàğ%²ZòIğƒÊR7²&¥@öé‚¤Ó!^BzjJ/*çé÷FQ…«fûòxè†[q\nXïtE`†Í@Æ\rb\ng?#Ë!òÃ#²Ì°ÎCiRÓêã‰-p<›íW\0(‹+V^’L\rÒPo-„Î òihhä2£}-‰»²¤¶+¿Î*‚b’d\"5p„ZÌF PÇ`?(¹	Oü;QvU‹ìŒ°ªW….QÕ(¯à\n€‚`àM ÒNëí\$ö\rˆÙ­\"Gu‘&2éR„E¨Š\"¡\räéÙ42w&\$Óòó¢á19~:Ï:;-‡¦y1Š•©àÌ26Îph:\0ƒìOräóÇ=)@}âÒÀ5s¹8#.ˆ†µ<N^Áp†ò°ÊèÇ•?=“ª„SŞ-²'Ì˜Qù@n0åQ{\nÉ<#´FÓÈ–†ÌHÂié°“®S=Q,k*Z£/¶(Â‘=­©?±±C³À‘°µBĞM	S@ñ>å‚9õFRï;³­.#@¸ÓêñGsÌõ4OHĞŒŸCA>´<°t@˜úo¬M`î‰¤4æ©½+Uã*\"JøÛ'¦ì¬†dKÔ+Rd2ôÏ2¨·Æ\"\$ÂQM©èV‡½séGLÌV‰Èel§CTo“­\0¾Ó³T Çá(¦lQÄi q=Ã.WQq†æ‘ŒçËr›Ç‚Áƒ”BF°%Ê<–”›pÂÎL”¤\":Æ±NôÍJ0LóËó-‰çÕPÌtX¡ô•“ä–ÑŒãVcŞ€F0,„rk4y'®2DPU1Tp>À&5kJìÀ´„KU·NµbYÊoYhSXP¿GÔ/Eƒ?5Ì¥9=Œd\0’bÍcÒ´çõ‡^é…Ô\$s¬P“ÎåÇ`’C`óV|3ãBe§•ñGõÉ^?`tka5µ^ÓVšÃ]yb;\$S |)\0”pÿåìŒ!<¡s^µÜœÁ‚J†€Ì†ÈpöêD:ÑYWDj¦\$Ö\nÂ5õnëÔD4Us\nôÍ]Éîz–H£/¶^§‰ï3‚…l‚‰í'6?Aó³[!2m–+Od'c	½^4¥î“lÖm„C7&’l\0¨,è]\0‚\r€ÎM†ò\r\0ÚÖÀŞ‡€ÛU¿QHş¡ö¹@6½q’jo'g0×?ĞûrVyr0òÖeVí\rP¾šÔ‘2”¿*Ë…émëd¢6Maôu-uW?u—&¿	š¥±	+•¶écvîò²]@V¡×[vSça´±cVP–éé1jn jsaS#thñt¶%tñô™VŠ§\n?6DÚ–IxW¡P×¾XWÂwÇ{ËyÇénW£x·¦,†°)%*ŸRÚ‘ïhÉ·W7¹~Ä\"À„QfğñT·2;	eY6/y¶RtIyn£?JyÇºÁòÒfóø	a•ÅA:Cx¾Âqµ9*ôUB2 ¤>›cnk8/YxSQpÒû”Ó(‡….óátXIv¸M^X3‡–àZŒ…×é‚w×x–=^wÌx{*¸~üÍRj]€·‡V7Û\\­µTèK{H2™Ø/Í8dtó÷“iÓá'òmhC(ûÕŠ¿4–µİt–3\r¦š„OJâK@ÌÛè“0/ß6\r8ëlVæšÅ_ô´j´ÀLÉ.¬Îò…k-adÌH1@”‹ŸX}t-;“ZxY:ã7Œòc/Ğò;cõ\"„U»:ûàƒp\0²\n\0ŠÓ3ƒèO‘Í§’8Úr§XZË`û´Õ?˜!b41eg{)†}+rŸ(x¬ÿxÊÕYYZĞTˆu.¯#§ÙB•}†+gˆ—¥vùÉ‰0ŸR—·ˆw½š7ÀA¹Ë‰ÙIwñ5–Kx°OùÓZ²±ŸVFëémO,¡S°¡f@£ÈÇÍ9Yûx£ˆğæ4¡ƒJal É²…‚YÓŸÖë}Ú3úxz£úC¢SR™×ƒØ\rŠM¥)¥¥fpá+xõz^£˜››:S¡z9¥²ó¨#¨VC‹Zg[0NDf9šÒPQx&0Ó\"Ğ*åZ«óò®¹–±—\\á„‡©÷sœx7cX=Vyã¢¶ˆºOŒ\nYƒ…á€ñ›i¤Ğ?§û­×·š\r}‹‰ø½—Üˆè’öQ#vj>T• ·ä—Ú“¨hZ9;×EM¦7Ÿ’Crò*+›Û=ŸwÒ©¦ÒLÎWs 3iÿf]P7³ˆZå~ú/ ?¶wÈ—ÛO ø¹±O˜[:H´´Í¯–ã‹»‡ŠK›»E,ë[›cÊº[M©ºe´UºèF\$ ép@Ë¢v¶÷Ù±Zío’}¼w·û\r¸8K{¼6ˆµI¼[É¤v-¨“­¾û¨uÏ‹yNÖÒÀ\rcÂNMğtÇi,èP¼²ÃÁ#æÎ\\‡l-7Ò¿Â\\<\\+Î÷,£õÂ\nÏrĞ\rrÕ\$’ÛŠø™¶×Õ¾xù¾¤.•‰{‚;û¯º-¦úí.|U„üYÆûáÀ›Ñ¦Ø¿cOÆœWÆØ!²û«*<S™UÉ˜Ğ¥[¹³ûSª²[i¨¨ñ§–iˆ¸\$r‘ğ\r{UÁÅùÕx¨Ê^ŠîK±©ÌÊô5sO¯zH·ÚıÍïw4fO4··ÌüíÍ<¯µÆs}ÀNLÔ—øŸ;¯QªŸ¥«hv»gÅË“ñšQ°ñHdw·uŸxÔÁµi-×W±9şXS©’‘…ö­Ğ™Ô”m§#­8öŸG»›Jc…Ğô¿Z?YÅM¼²ŒC5«†h¼‹Ö™¨½q ƒ“F[tµÕBYÜ[§“†Çátı[Ğ½ğñ}­²†E=³¬80xveÊ\r€Vï€ÓÂ{:o²‡­xÈÀŞ€ÒË,o\"Í€ÈÊˆOLäÜÄÎ\n ¨ÀZ\nÖºôI´cA»¡T·i”î¨‰Ê.úŠ6Ó””&¬¹¯Ö	Ûµ‹ÒıËâİÌäš>ÇDıãŸãÚkÕJóİT©šş„VYÀ0çH…Ê€4§ó¶f_¸ÿÔ¯1\"}óßsd=ÊˆX1È‹EF‹ ¦\r/†ìÅl	G]e¹<ó¹apu°šU>xP;|Iw¿6B¯Zàªd¾œãâ‘„ugndK‘Ú€¼ıĞòAøk§ÜÅ~F“X°Ú>²EkXmn¾pw¸ïºyåÇ|¥Ê‰	/Är%‚¹éñò±×Ùcf%’[…vÜezœÜÚrcøC§&>(¹¶‚‘ˆÛÌúq`ß:7g{¢œÙäØ\nŠÎ>cÄ<œLàŞ–l1`»éšVÒWØê³,ˆ4!Øës—RœçŸ÷o÷H¸=JBäZ‹âf\\Ã•ú@I¦Ã3ıHúà‘[ÖØTÕt@Mä\0\0Œq}¸¼šÂ\0Ğ\"``uªâÖB½×´¹dšA%{ò¼Ñ’·@)…ı?Ø­Œû'jŠ8:…·JêÕÑ@ê‚Ÿİúe|ŠO€¨'Ì%˜cZw!˜˜üË\$â?ÙØî·JÛjjšG;@408B€úğĞ¼d`wIKÿU~É³•¿5:ÃáS™/D^eí:i^i‡u(€€4	 :˜À"; break;
		case "th": $compressed = "%ÌÂáOZAS0U”/Z‚œ”\$CDAUPÈ´qp£‚¥ ªØ*Æ\n›‰  ª¸*–\n”‰ÅW	ùlM1—ÄÑ\"è’âT¸…®!«‰„R4\\K—3uÄmp¹‚¡ãPUÄåq\\-c8UR\n%bh9\\êÇEY—*uq2[ÈÄS™\ny8\\E×1›ÌBñH¥#'‚\0PÀb2£a¸às=”Gà«š\n ‡ASZ‚åg\\ZsÕòf{2ª®q4\rv÷ Œ®u´›Tq,É..+…löÅ£ Asë„Ô–\nš‰Q¯ºõÂ{±[w44=ßeÖèùH.N[›­Şy3+Õò/YÖH`»iü’×ĞH:]PQdŞu'c(€Ü7„€ä4ÃHØ2Œã(æ\0ê8ƒèşƒ@ÓƒÅ®î#Œàªè)lì'®)p“D\nÄF\\;-š\\\\2¼X³;h*Tà=Ï: Ú7ˆ*âæ!eÉø9ëŸ­ÑS°ô¶\\»Îqp„¹;ä¡”R[¤ù\$RBˆ¼`P¦ı#pÎÅîC.(c’²4+RØ¡´Â¨Ü5¿ã¸Ü£ä7Ià‰	CCæşŒƒ|ÿ\rã @9Áã…G0æ;Ğ\$:Ù¾MKV¶—3ƒDá£ncm »Êsä„¯±éq,¹£\\á½Å@ ŠkÃS²ª›sV<ëâ†Ù«	3€¶79(¹pëÎ­9Ll·Z¢,©êÜd¥8e<:èÅ{½»\\? ÅÌzƒ&ª}¶ÏtPÙÍ¨û»v§äƒK_=Ä=î· ¯”~¾_±³Ã,_ï’~¡¦TıXJ§¯“)8—ù®J5\\)iêÒİ</s7l»UäÒâ+,¼§3uŠßN’ƒÚÕlvRßù¢<§3«æ%#ÍEÂø˜hH)g-(xã½:YãÃŸâ‘3£½Ê*e0ˆ# Û2Ï¡E¿ôu 8RC•0Œc9Ì£8@0ëÔ ÅC?£¸Ó\n¾û<KSÈæà4C(Ì„C@è:˜t…ã¿\$:Ö¹@Ğ8^2Á}*9ÒôÈ^.ğÛ@?³(Í@\r°Ò7Áà^0‡ÎµÇ+‘š|µG,âZä¶jvˆ©)údù-•RÔê_ìŒ_h/–ÅĞ“İ«c£¤£Ş%Ó'y·o¡kµÍŸœÒ]’›×”ºVÃgìT9SÊ\nãä7m£˜Œˆ#•!øê\nLr/E ˆÆ<[•`”'«\$+¼nˆ¸_éI*eÚÑÒú^8¯«-…ä‘	ùA<è è‹@0a¡±G`Â¨e_è¼İáOJB(-‡d¦1õŒ_\r3cH˜ùaBiËQA7È•ƒR‹K)Ì_Ë¬ù¥^ù|hˆ¡ u†˜›¹Dô¾AƒfŠ SÿcEó­‚†{ÉlƒîézŠ2zÑ;D\n° ¾¶‚4+\rˆ1\r uÃn‰âè~TA\0S\n!1î¾bˆ‰W9™®®·ÆzcÒI’|¶3èÁ‘Á[%&J¼óÃ(‘”¤á 2ºÒzòÔ–rÔ0¦ Ç-j¹=¯’Sæ˜ïe[8WÊ°¬	ƒÀÿÊ;+XÓ0ÊaˆnmOÙuÁ¼îÁª&Äô Ç––òå¹áNæN«£%._#×ˆGÌĞ@Â÷	Â¾˜õuÃIØıĞXm¡ÍG8'JáC u~m½=¿ äCË²v„òƒ0|İ€f\r!…Z\$–` L«1A!y\nK  P	ğ7RzCJéHeL76Ç`³_BXiş#ê}Û{…¥A˜3Æ¸‡Ot6 «	-5Lr o@´7@i¨um-¬3B°@xgL¡ÍÀ@åUƒg4‘¿€@ÖÃpuB` 9‚š‘;*YS‹©¨ÅBıØ£fªÁí­ÒxÒwAn¬9UvØ™Y®	õÀ:nC#]pGåÂ¸wâÜkr.MÊÙ70œÓœê&–‡G^çA>µ¹3Qòy5¯W02êt.\nªÛ6ªæ½Ü\n§Èlzi…\r§Êœsßi·#©¿›7q–9<	ª	Ø×>è[ò|À4¸U4à\\q)Æ8ç äƒ»”rÁ¹>‚ç2æÜí2¦”ÚØ:P’C‚\r®p:QúC€ÛÃùAµ¼0†·R¥íTÀ‹}ŞHôd`I To‘:I×kì<´má×;\0@İƒdƒGô8'Û€ßÈa×uGÕ©¶êìƒ¬‰=·d*ƒ1s8;ÍL/§àòT¤‰•)|W‘éåIh“\nÏ*j˜×*™æ°2®à€(€ At*æi‰êº8l÷³\"ğQIØ\n£ºúbFÚƒ@ˆWòÙC¢Bê1³âŞô2˜ò©›åƒ˜—QÙ³7ìÔúX„úêP[pjUµR\$ö…]HnÉ½ºúşCº—õ¾¸ AŠòı‘2»hÔnXq}Ğ40¦‚3ú<‡‡L%­7UÎQ|šM›[£=˜%Õ×çÉc3é^danW“¹¼™¾Ñ&u)\n±”R˜{Š	©,Hß§Xvñ³—y©â9 ¦Yw1X@Ò@Hy¨’ÌhÅç0RAnl ¥“øm²7Í®ê„öë‡È-J %…vª<Í§3iû”òåTV„\$x¢ïb¾¶·Éà(\näÔ\\u}œÙ!IFg`Z»wAn(mXœœV\")¿‘·`¾C¼â.'`\nÄcñ\"Ú¬U·ëz7\$d˜ £R·\0Œ3<‰!§\0):EÅøÏGñ@È¸¬¬\na2g©1õR{ÉÑˆ»€¬'@Âp \n¡@\"¨|‘&_/ÙÔ`\nºJ¨è6\n®JS‡ %C¼tOs€ÚüÛtÜùÏ‚^\\K¶¢E×ÀR¬ó·ş!.!ş˜.à\\å–ù4Aù‡ß¢òØRªakM˜/·w*yIJÙz]ß;­Ÿ˜ìÅDQ.İšî“JL[‡¯_#Ïzî¿S3å¶V+ë{\"\nÿ)Pf¯ø™C¦|	ÀmÒêÃrbdLÜoˆ]ït”hşWÄº”ä` rS£Â tê!pe¯²(.ZÜb~öå^ÌŒÌY‰Ò|¤PxJşç£Uâè9\"~7\rÚ«¦êïcBøñ¦^÷/X*\$Ä\r ô†J0À\nä†I¬@ìHĞÏ¶b ˜\rç*ĞÄ†x~ÀæÈÀÊs€æ\rPºŸm•cÔ•m4åè»kºÉ*	'ò@ Êâz6ÅXğ%¯´	 Ü–„Ñ.Ôã(îCæ>(\"\"“Ç¼•çÂz„x-ˆ¶-¨xTû\r¦ÿoÊ™L.æ¤U¦Dx{ë\0zoz¨&è©T&NşZoFğddğ°Œih`Ö~À†p¤\$×Qf\rhšËä–Cfö)Æ÷ñP/\$@`ÎA*}Ñ\0nğ°@ó\neX-‚*)pÒğ*ûğ	)5NZe\\£äGbPFJ'¯Ù0Zÿéé'|d±\$XæPòÀ¨ †	\0@â¤Qgä?¦ÂÆ¦ÈRm\"‘n¦I¤ÒÂøığÖüü­À^0ŠÜI„»QjÎ6Ä^dd^&R\n‘î\\°£ÖW%.gó\r-2*ÉÌÜøƒ¬üh,=G#©Õ£Â/†&22,cR2%¢y\"2bWÒ<-’%Ö((ø§iß\$C²p¯’.]²4@˜î†îşé¸UÄQ°néşÚÈ\rĞ¼n\r)är¹®š&E¥Áq(qJ’ÆˆøŒ4ëDèC¯²;#¼bèô^(„c ® ÄPîök®Ö¥²+0Nbİ/2¾I¯g¥°52æêóÃŒº•OR\$ˆô©*ü7‘(Ç†]c†õeÕ3¦0;ÒÎ2	æbcl„‚_âd•Ë\0öSB;#>F¤C Í¼Øi.øP.’Şü¥ÒCË„IÒ˜h¹\"©¾-„¯8,ã8ë'¥¥3€°ˆW2†àŠ/R”[Ğ¦jN®VS¤ş“nF‚d'éå\0ò>ÚÓ¦ÿÑ8zÓÆÂÎl9cc;ä:có7“®Šdâb­pûÑÒ™(eÈôUnë’„äş˜â{4ÉŞ)‚°Uˆ|5Â~hˆÆÉÓ£BÎuC\"€õBÌ&\n;îƒ-Ô/D¼úQªXIZ/ÉC²âúÂ¬EFSğô@-„ƒ4q`‚\r€ÎPî\r\0ÚÏ@Ş†\0Ú¦©ö©U)?ó7I@ÜáŒJ‘TÎÑ´w0\$Ä´ş3Ë)tb”¢-ÓõD¡q\0TºUÔ¿LsÁ>–”´		“SìşCjş©?I`|G«Kp1@­+Nn—éy;Sˆ]¨7G`§Q	ƒLt—¨ÂÕRáRRõÉ]Fc‚–5PÆ¯çÕ.±äfGĞšJş(3·5UIæMTì:æ2HCg\"u5(ˆõG¤A%üùOóî•«W\$yQ³İ<ÍrÜğE´6q`Îµ[S”eLõ?POS‘Wï™X&IXo¿X³‡\rTåR³ÚI³ŞFPq&swH½ODaO–·‹@OF€)TE\nH8æ4YW’üŞ;Æ‰gÊŒâç‡pUÏÏDìµHÿGEÚbu]³9\\ÑÁtL|ˆ\0]¨5Âouæ•D°C±UX\rÕ I‡ˆ;ÑË\\ÕèZóÎ;SÓçÌø5ïcÏMgË5sqC•¯Z•ÎştÈcV\\rOXõµ=ö~cRáRTQ‰g2_pI¼¸Ğ7#W-ÒáLTv›¯r‰î¯l\"™ZtkZ°‰Iiõ•k–Ï,Î}lUÑÙ<–ËhU;ZÖáT(n¶¾>VÕsãlÔkÓ…pó>‚©Tüï¤)Ä¨8pHÜñ{q‚&Åş<óöÊ’ş-‚ùrˆ“nÉÜ-…N@¤o&¹QUÉiÕEujåu¶ƒfS×[7cu‹éuÖ›j‰éjÖımÑG‘	›T³L´ıF‰d@@Şm@È£·Nw«üv«cO÷¥z“™^(ô3w^Ô^#Î×ãv¶xb©¬â©´?µl•“L—Ş›-KX×o—ë<îs—ói‘vÖ‡wFÕE÷ãwØh×›h¶ÛhãjLI¯å€U'/ö1nB\r5]wÈ+ÆºË.&|i5jx5j¶ú6sp/)·Ä;ØC{p„ÓO†‰4dc;75c7µQ@ËƒòPÍoäö”Å¥4ÏQwˆ¤Åg8mèXÓø›ˆXˆ?X£‰‹'‰´†Æ•€\n‘‘XşI«Œæ»v¸h—swŒÊ7õ…wƒo¸	oöß€é!Ñ’O¸l>`AQ”_ò0M×‚7MqÖÆI‡Ñãˆ	OxXûx”ÿhÂÙ‡„i‡ó1‚‘N6õq9%‡µM’Ôi”bx	\rS&”GtÍà›íæ(f!:ôEåX²G'Ë‹Æ5}ƒƒˆhÅÚ§V­7h1/ƒ†gï\$§vÌI4Û§È·ˆÓ™™“f•i'ÓŸ;¯.ñ(®u˜‡Ù„£fY`†¬ÀØn@\r8‰j÷?…ÓĞÌ7Î(BxÍ­êQÍp¤`ª\n€Œ p¥‹,á„Í'²JFUq˜Âİ%4Ú¹6û%Îd‰æ\$Ywaj•qv\\Îât@š\rîÑ¢ö‚<<âœƒ¥_B\n™ÇüFX^;dß’¥ÛcN¶•mós=.‡CÏBÛ8pƒQA×ŠëpGFLó\n®Ètê„B\$3*P­¡ÎeD‚ú¶eÉİ2‡ĞˆÃ4wå×6u_B³ù=‡µ¬Ğ¬×±*ísûXÅa\\Ë	—3™¢Ôƒ×›ôéK–*I¸K®øo„sªNAcô?˜Š`Ş\\kpäÂ™‹„y5ÎuJq«rÆT¹\$à(:ü>txçN“š”×N¶ZL:HÚ#Èá´÷\0ÂeJ[JV6Î±#?ñBgp8ƒ}%Ù«§¡‡Î\nÆĞ ëI6¯r[†F't“v™É-|‚†Ğ\$ñfŠÃÜh6´K®:F&Şó#/š;Â\nbãÄ÷(Ğ“W+Ï•®À°uPINÍ*UÏRúZŞºç¼:ê@Şï€ï(dKH07ƒ2¹‹qË¢Uu}ˆ6|-È	\0@š	 t\n`¦"; break;
		case "tr": $compressed = "%ÌÂ˜(ˆo9L\";\rln2NF“a”Úi<›ÎBàS`z4›„h”PË\"2B!B¼òu:`ŒE‰ºhrš§2r	…›L§cÀAb'â‘Á\0(`1ÆƒQ°Üp9Î¦Ãa†l±1ÎNŒ5áÊ+bò(¹ÎBi=ÁQ£IªBa6Š†°Ş ŒšçÖCÔ+i5áÉfÌĞé€7àD)‘Òù~—Ã,†ã–¹2šÄ–C€2\rvóÖC%‹<ÄN•œfÊFe£á0ÚÎâ\"v0›D¦ÇS·‚ÍÇ#¬ÜiáâL ¢ÔÊdŠF#]H¤»Z®WESq¬Üo;È¢G(ÔøÃ–1N{ãy”æ óãÎgSÂ4Çæ;£C\"8„¨ô¯‰¢ºœ&£\"¼–\r(›\rjÚº¯ÉòT…Ác¢N(J\"`:¬ic¯C\n&49XÚñ‹€Îé£ÍXØ4B\n’ã(Ş¡‹@¦4qÚê£pê¢«0Ò¼š,%ˆ(EÃzº\nÉ(@½¾*ü\n&)>É¤î€Ğ÷¦òØ‚2-h’ú¾ïÊş?Ã“0Œlèæ·\rÃ8@…ÂOƒäÜãHè4\rê2\0Ïğ ä2\0x…Ê3¡Ğ:ƒ€æáxïS…Ãà¢Ar43…é8_H@p(^'ağÚ7	ÌFc ÒåxÂ#’ê&‚­(,Œ#‚i3E´’‰E«ê\\™)\nTÍaR93k Ú²(ã*“2“÷Ÿ4Ãcñ¡P„XŒ‰c:7Åô<¶b\\´å/K%Â,£C¬–'’Ş4´Bô›Ë‘pçyEp»l\nviNÎPÖ·##tX%ÜÌóA¹€PĞÒã*ÔRn˜¦›¯{Ã`P˜4¢í˜šÔ´â¶˜£¥„ÌŠÉkÛ„ø/Á,æFcšhê\n\"d1!¦¨0ÙÃ[¬ÙÙN…\r'6íÙw¤ò-Œ]7]¿\n[nŞKC­¾:Ü;.¤¾JeˆA3mú´¬\$5±„RnY¤8'«£ÌX4²ğ‚5êh2i3EÉÏ7ÎÌó½Ü\" …ºíÑ˜ùÙĞ@Ú:É4°Ã\\ÓIˆä‘Bqs˜<Ø¶:9K×\"”3\r#>ø2ø!òtû´éÚ}\$2íÄ8cw«çï—¸2Ü·9Cš9ŸÚüÙ\"F¡¢chÉÏ“é§¯HçÜš\r§Ú!Ìˆ Á„=Öğî˜Rƒ4¨Ít†ã@[ŒÑAÏÌX‚åú¾B!Íb,9œ£˜Ô	Ì{ÄF“XGc|'ÅĞ!-R‚„q7§¼†O	&…\$š?ƒFiM:\"p¬5°c†DH™­RàL©µ:§Õ\n£Tªœ;ª•WˆÚ¯V!¸’—´°R·ÇÆÍC‚3Z²&eÊ/sÍ… á6})\r:©PØY fDhˆ5Â\"™#9\nZDÖ=§Rƒ2š9äŠ;XğœãØuÀ€Å†Ä¨NRÓU',ÀÓÄ¸š§ò TJ‘S*…U\r•prV\nÉğ>'ÉÀsÎÈë†øø“jJHr9Â£„DVºë8f¨ÓÊğM ¡i-,‹)SWĞÃ@Gf‰™ÀÎIˆ›–7°Oºcà<ÆB	¿Ã-% ñFëSš*ÜÈ™3®q\n‘Àª‚Ãr\rpFƒiE`q\"\n (°‹9!„€€°Sƒ2Yh”¢˜öÔ! yBg‹Nc ŸCtü,ƒáé¥(n5²àiÉ\$ù\"äfi\$2‹q­5a¶m¡I½8I\n ‰+Óï	4d‰E«ĞÜ\n2´RKä;²ğÆŒ¸gSä°ÜUPAI e#”úzÔáES\nA‹†£Rr¤Ğ d!ÉÙÂ	\n‹Œá#\"œZö`€ÌæJ1‡ Ó4í‚ €&H	HC,Ä•¢ê„é“&I!L¨j«'¢d4‡Ä‚„vÉó9æ´1&.`ÔlHZİ\0Cd%Ñ\0Â¡·\"e¹JÓ’0t !x·°D£´c,Ã!äI¨ CËÊ\$IiØĞƒŠôÑ‡¤p#JFCeà€×^\\1y7˜Sk)Ì Xûìtìİfd‘;¤âŠ„‰075©—Ã³[­™>~Š\rí)ô\\‹r²,eo“w\\Âp \n¡@\"¨h H:ênB`c\0D]Kyv¦DwP()rx„\"P˜q>)Åa›ÉÆ0cÒ:;9øã0\"üï ¢W¼©M(<£?Òmñ\rgQyì¶¡Bptå¼¾³Ã®,A‡\r£×A[şmÉ).Öã[s›úa&‹\$’¶z`à‹vJ;ñe¶rrìû~ĞÎ	Ó®Öù4éQík–ê\nÜ„øk7n¦c\0¤%W ¼\r éç©TBèn_ ) èm<}ï!Ì4S|‰È˜\$Šáš-0¦)a²»‡E|gN—X™6±S	mÄö3˜L\rê¨ë‚\r–fûãuáMpæ£\rl\"UG¶ò8Oy%/Ãj„uÇÒ^îÚ„7.e²_€PI\rÕ0‰‡Cï\$RI\"„9¹\"=ÀÙn8Ñwµ–ñQÚ_†7@‰„ÊğaÂÏ{3„:˜Ù\njktÖ~?–Â£D:K‡”¬#E™÷ÖüQ[T1“i'‹(%&•µw÷I¨“”‰-²¥s'ôeñuô*@‚ÂAÉ–Ens.•®tƒu;=§QW‡T%{:_À¼¦¯æÄŠ—âşÚ†?³¯0§×WÔ-ZpÒÒ]€½ ¦¦_=­xö‰–‰>ƒ=¿©÷Ë» §îË´›Ù.õ•?m&<Ôø!R_ÿ‹³÷¢’ Ö×y@ëæøYÉ9§GuçŞÉAnÔm½+ÊğŞ£Äù¯®3ß™õ~3`DÙ°l£@QHğŸ’»YÀ×úÛ•C¼ô<P¯Èø]üÓÑôP“R^<H ;†PÅ~Éû¿„)Ãd>µ=Sô³û#°·”'Ûã(ú<ê‘¤šéUµ‹]pÖÂ.LÂô\"Âà0à¨\\ÈŞ7!x0§8¬`Ğ*\$ó^òc4:3ï.#\"„ÕMŞâÿĞ/Îmlm­ˆıÆôÑÀä+hø©C./åTjåva¦úbÆ0Cn\"G\$É'.LÂË*d!ÈşÔCP„\\Ç%Ámc…\$¬ÆB“E°àâ\"á\$ämIğ\";\n‡ÀKæ,„z›ÂèQd–xËâ\r­´AL²¢’kÄŞäC”;À\rÄ¸KÍ ƒ³-pĞ&£Fb/p²ÙílĞø”Ş	3¬òp1Æ©ó¦ìAGZ!mPZu†ï!O0}Îv~¯zq„\$8Nê).ğ&ï\$ò‰˜¡Ã‚RñV/ï©O0âèÌì(ãF§\rî0Â±‹ÅÁ%1†ãpPuX“CŠáã©\$klAå)°ÏÆ,£6\"/ÜFnpR±´Sq¸†\$\\ëã°q\"X+d›rÀ‰ÈÈUğ£‚Œ™ÎqèÎã.6Ù†Ï-ñ\n*\\,œ9J:mäŞ…Íñ›…ÄŞmáĞ­mŞ'1÷r##2@\\'(1’52N2)¯1%q§Qª…*m,g’Lr²bwC&ÍŠTgNßŒT{Äd<FœqÃ‚!o?iDJÑh°ó²Ÿ%±\"ó§\$²fdD!%†IÒ¨Yâ 0+æB<¦I!ÒK,IRvÑä‚YhØ!èÛQÆÔ#¼\$S§ :±rî2orô¦èM+ò÷-®XˆÑ*ó\n,³+3Ô2¿23äNNìî@ÊD`È=ƒú:â8ãÀÊä0¬„FºJš@Ó-4cDMs33bDùmÓ5@‚}dä«óY\0.]/3åR©Ótb/ÎZ\r)•†é8£E- µ)0é%nŒCn‘70˜s§9«:®ç.“15ÀEÄfdËÒjò]é˜•=VÈÈöb…ü]†˜93È‡M‚õ¨.ò>M\$ÌˆdöóŞ‚¢²\ràà!D¶a­—¥ğë“êš-<_1xò¢MóóÌ¯ó\0„fk50\r0\\„4IH\$CtBÃpdŠ\r€V CcBø¢\n ¨ÀZ¶‚»)¬ÅêJš/Fï¬`ÁE–Á‰Í@/\\ïcm”„º9H­sí\$Ë^øƒub<GdÌğÂ7n(KÓ±D(~4ÂQJ¦˜œqFç¡b~âr‡¤‘‚ãB€h\n!lğ¿ã+ˆ¡´\\\$R€g^`“ªğYÍ‰ÂZtÖõ°=Ã,ÃsíÅµÏ?@«Iğ_ÓRBıÄF¼Äì*!†‰;5°µ’%…±PñßNÄ¼¼ 	 ßêYl°dĞØş\" ğÄ@õ\rpÚØÈÎè°2E€¬9¦K`„\"ã\n\0Š6ldÀè0çÜ!Àõ	¦iÆgZuˆœ§×'´³V\râj!u„ZÍ¦RÄ¶\rêríû[£šÉ´G†Ê°òŠÌF\\c\0ä"; break;
		case "uk": $compressed = "%ÌÂ˜) h-ZÆ‚ù ¶h.Ú†‚Ê h-Ú¬m ½h £ÑÄ†& h¡#Ë˜ˆºœ.š(œ.<»h£#ñv‚ÒĞ_´Ps94R\\ÊøÒñ¢–h %¨ä²pƒ	NmŒ¹ ¤•ÄcØL¢¡4PÒ’á\0(`1ÆƒQ°Üp9ƒ(¦«ù;Au\r¨Äèˆ*u`ÑCÓâ°d•ö-|…E¬©X¾/±¹5ş¤A¡¨bÂQ\",b8\$4æ¼ „ÏcË<,[\"\\c0qíE±ÒÒš(ı”É-¯cW;,Û”“-c\\QeŠ‰-Z)x¬b}8GÆ!ÖLş¯)áÊ5µ‚_OÕD¤¾º÷sUÚ¥Â¶›ˆ7ÚÀ¿J*Ìé°(r|ò¤\0Ù#¡Ã'işš¼ı¤êz0ë)28Ş·Â4ò\"ª)?({b²BLbjŸ#“|h&)`ƒĞ«Û¢mû\"Å@îs¦Ÿ¨íZşX+ÄŠ<4Ğbv’®c¤ H	£(F‰)!°êZœ’K\nZ'(Â\$Ã¦’8Y\r¦¬ô®İ³ì)rè¼M“')Ja¢D0QJ@F+#š¼°*«™½R¼S°I¤ÎƒŒãQ³sBP8n,zhR.»–3Ñ),—¿ñJ!š›b‡!Ó@Pğ™ PÑ®Œ„®Ikí\",’‚\rZ?ëğƒLªÁ¶¬áƒìä¼ˆ§(4”Iò=^š\$*QÔF„æşj8^î=&Ô:¨ÀP‚2\r£HÜ2R”ãÌ•zj§-V³5°y#\rU¨¾Æ}³‚¶%¼¹Ú|Ö!\0Ğ9£0z\r è8aĞ^ù(\\0Ş•è\rãÎŒ£p^8#˜æ;å£ ^+AôtãÌÚÊÅ\$	S4¥´¦‹Öí‡xÂ9)©cÀRs+f'ò:3IC8¢Â¦X¾AÂŠslD0ô*Õ¾fÚh;›6£¨¡gˆ§­ûÊ¤DHòø’:ÂÈAiò óÅ¡(É†*©Åq–ô=Çñ{_Â8å•ˆŸ¢Oü¯+ß7VEw=aQš„J‘t‘âJC§rš5©è	Î…Ä8p¢ÈÃöÃÃ­É²bm8±0{mÓ%ä\\Šjj_\\ƒŒ*È™idº\rÕ6‘NîÃéu•šÍ\r©Áó!¶E­cJŞ6¸Ü¨½¾#˜LY·G][wÔ‚~E‰!;4ÊØ™5æÈ§‹‚#©İD5¢Ò„¹ámGÄÖğÂˆLo¤q¿’§*o\\ÍR›0ü‹D0MÑƒ’„µ•á‚[MÀ…Â¢JÚPè…8™Y’b,Ñá[][0îŠ†iÛ‘#G-«C%˜•ÖéÙ;h§z²KÍ(Ø¦B†u\\ˆ'áÿ“µş•Cß'ªë\rMŒË_`&‰Rüüß`‚WğùcD—ÛcJ!G¸uA GO8ß¢0ÒRÛg¯Äò¬ÒÕZI4:Í5§’é\$ÙñF&qğÇ3lQdà>P\$ ¬¦¢Qœù•JÊGäñŒQ/òÈÂ( -Ú%OÇ ğËSREåsëƒ©¥†ÀèYâ%&­B‹Ù^ä—Ü†/Ô“ç\"öæêR#¬%%æÄŠˆh¡â0­¡?|“`æ¢7ÿÌÚÁ!L9ÈD9|”H.0ÒmÆ·Y7ÚäŞv3Œ›Ã\"PM'‰(–NÁ;•šTYóÍoÏXÌ‰JÄùAsñÅÏâk@í \nƒÈ[8(=\"Ó’‡Nz7:¨¬k¢ó¾O\$äÚ\$:ô…ŞÒ2³IaÔÿ&³ZhĞÉGB¤RsO‡É<(‡\0­Š9^:™§†šÆˆ‰'‰¹cÀd´tJ\"€]ëÅy‡\$×%)ÑÎ‰Nˆ‚(Å˜ÃcŒy2&HÉ™Elelµ—³^xn!Ğ4Ø–vÏŒ‘ÿ&„8]J’¼°\n!Pwïã‡`E=i­óÍó&c93…`—\n~5•	z†èzµ\$F’ÔïEİ\nÁnBôïFÉJÍÙøaë<ğ[ò)Å”î®ì]Œ±¶:ÇÙ#d¡İ“²šÚËs0fA”<Fbìk2g’€hŒLTÀAôtZÊ›~«‰ø´P5‚±Q\$E:#ñ%„9»Ğ¨â×­b½!v^É[êá\"Ÿ¼YGE\rº\$5Ï4X«JÅ‚¦3›\"•\rÈ}åß”ÎÄedç*	ñ_Úq|m¨²¶5^ÙÃR°FO|°‰‚Ù:Ÿ¨dQG†	<›‚¼hÒ¿˜(-?cŠx\n (Ü„Ÿ&¥P\0 ­›èO0õŠñ·K<9[Ó¹²ŒñÌ¾2¼'ÒŸ':|¼‡~âÑ5„eoFXb”Guà6¸€ç8¾ÇæÆx¡úNNbÆ;2¸‹áGN3J\$_—\rÎ!¤µœh‘Ø¬pš”—†ÿ0®/³Å×Ô³\0#´\nLŠ}D`\"’Â˜RÇ¾Ê\"º1(­kBŒrÌ©Çİ'XZÎ#5hÀ!Óˆİäº“®P}“}îÈÅLÜ³ëÌÄ²\nJ5Â1œ‚0\$Seš4Ö÷fv³áµÉ–d_ïªl‰™†ÿÒzãy\nÓÏ\nˆ\$ñZÙUnƒqÜê×3ÔÛ¨|İkí;ÛŠVîémP64\0¿·Éä¹Tˆ¼@'…0¨ú´2£\rÅÒî­­D¸Á#…nwj#Ú‡µïÅ.‘åZ•Š‘²Ê\$)°ç\"O-pÌÓnÉfF=Y_oÈs‡¨	ã’PŠ¡¹âi·NëÕ\n.ÁƒT‰°àŒï€g†Ga)Ÿ}ú'ø›(…‚E–\nHB‡–YbD5š²é‰Tx‰°y„`‹X6`ŒÂaÈ@†ğCCÂ\r&ã©lhGbâMû6Ü%ÖÒ‚kU–¸Áñ'š#²l«‘ÛşA™T#Ÿ?=RAU‰õ.ªQ~ÉêWõ±µ‰õîKU²\$P[¼´œŒ—j{p\n%zNB”J¹‰Ÿ=…à¶Ù¼¾;¥Åy¼ŞÒå¡v/úÎ#(‹ì-½Z*'{iô´8ºÓqu§5\r-ÜXf¡ö“4\\?2=\"´IVÆ–É¬O¤V˜T+I¢6£ªO®S!u\0r¨Hü™Oì7mÎô˜äd=e.)ˆj*\0&¦³èÅojOLjğb\"Šhê(PïåxmH®ÑgâLá 67 æf0»àĞ\ràèGÅD0- (‰9Â¼&y\0½#DlÇ<‘Fî<ó°‚oht0H‚¤&	 Ü\rè\r è`@Àä\ràÚ ÈŞ,‚|çŠ¬l¨lAN(îC§Ü†\$Zò.”E': ÁLİ†Fe\"É\\o®èPîìSí¢ZØYoÜAe<0.*ÿb:ˆpHoßâ–«¢òŠîX'á/dm%ônÅJPÕ\r€å\rÀÊq`Ä(ÂÀêŞŠŞÑw0j[-\"îçì‚Â¾×Å\$ĞvuËoĞ‰ŠÈ¶E’w‡@ ¨\n€‚`}\rø¿,’J…ğçöK,Ø—¬8ÌäˆŞÄ¶úß¨,r\0^-©úVˆH!trƒ…g>ükò\0³¯î›Gâ†ï°Ã%®–ìDhCÈÜĞR¡cÈ¨ñşÌBü¥Rß²'î!\"¤²¢,ŒÒ\$ÿ-\"ÒSL| r6…r:sÈb›ÒCÒ !²J…RO%2'ÒÕ%ohnşÆn§?&Ü%Ç!r](’&,C\$LFŒÊ)2€øN©(Ò@(r¡&­Ò•('3%êY+2Ä‚šòšFoºôçøÍÒ/'ìB\rnA&Ò*Œêql\rĞŒ¦j¥>°t=ëd\$êÒó(Lú5Lÿ\"‚>«bíèJU	/0\nÚ„GEÒ0.àáräJ’´(¤/¬?£\noææV¥\0§¨˜3,zZLöÍjZ‘²AG0Ztâ¬ó5â%(ÜNÁ<3lYÌIÄ†èC‚3é–Ô#VâPl¡­0H8Q³ s¦û\$Ò¥9Å–©ç;NúmB-ÏÆ×®úÓÄ‘Ji:³Ğ‚ƒæô“Âô‚›'+ĞG=0Ñ;(’7oÎ˜nä årói=NöV†İE¼wE•0ÃÒx!‡‰,Ü!oŒ*óˆ@B´2ëË\rV&è30N!Â5D#äó&·@ÅŸDíĞ€ã¸wlÛ0î}1BÈ#?Î[\"c';°D/bÌ'q\0€¤L Øæ[\rÀÑ †\ràØ Ú\rÂ#\0õ”TôdoI ÜÜ¼%¤IkjüttûßGÅ¦ü/ØÏØËnìcÈú3hüRMSë&Nı@4ßNTĞ‰´ì0³Å>î>{\n-'Ms¤û5ˆÕ¶´îó‘¨˜mÈ‰Lf·;”âøÂşâ‡ŞZU\0ôŒ0m‡>›oæß*tGd×*†ı;;sñN*ÜLò;S•H§£5TÈ½U-+ê­RÕ1Òº+•>IµCVÏ™WéTçU'+*¥ÖÏ•Rõ_<èi²¢2¥½,Ö1-=Ó©GÃ¹[!5¸ï5G”öîh\$u´ÓÕ7][@ûQiºóÉÁS\\Á\r9Ól'â’QÆê¢Š(Ò[*À=spè²Nğ=sw_||†ª¢(UHeN\r,ÁQ–ÌÁ?ê¸îíê´9glØÖ\"ÔÍPâÑ6£q0UÉõ¶ï7QÎÎÅ?†ÚVHSåÁ`]î1ãş5±P¿'uÓS¬9PÇåU²‰Lµ3iÉLuèˆìüÈû²‰i1öMW=u§\\	GPˆÕlaiu«Rsd×6×^tó^µÅ]V½5ÖÕTõnìP]ˆÂvx²…‰'	håŠé*>¿¨ÃëŠÏ³:VøwÆúELFlĞ‹utè•Sõj•­rãs(¿suf'•ƒG¶«tr‹·4Åõk,‰ZÖ{5(ş‡¤æ–m÷fm\rF@µ—WtoV»4wnz…mñ§ov+w×D÷´~\"~ÊëüŒ©,?ñØØÑ~ş¨‹‘5vÊEõÃu1†Û¤‚2VXÚ×_nvµGÇ¾ŒLÓ\\†½{×9UÕn¯óo…ÿ{WË{—ãxQIb·Ç}õÚÚ©zt7¡[÷Álô|/XnHù}v«wkó`¡ÑªÆ\"€÷Ñ<PñRÅ8ğ>Š°›3í]CÏ@e›ø8áµ!OU	‚Vù…PTá±Và±Z*8:xj¡E…Km—ë‡˜|¸Xk˜!vVí6Ø†*8,Xñe‰pVRÖßleepäŞ€ÈépsQT}‹\nÊ}¸·>—çZ˜ƒZØÁR¶±}WcmÁJ?äùN‰÷1uˆ¾t#DÑGDE7!bx~e:.qçnŒÕ{bÍò&jUµïğr9)9²B'‘øÊé…Jæ\$•\"¹-yŒ\ns\"¼X§:Q3”G²’C¿˜ê¥yÊ—åÕS×KGv˜›ÕU:ç“Yo~•…Wµ¡“5c“xM’µŸUj¯”€i\r€Vïã{g3	íGqa«êB¹nÕ•Öİ2¢­e+EmBøQ2¢È Ñ ª\n€Œ q)\nKR0şUçMÎÍhr+²u ¯Ó~ir’ˆäÎÒ¥ yé.Ãèà:	j¬B„T ~û½t‚·u‰)²\"¥Ê8‚5'\n6v\\SvóŠN+Ö¨Fš’ÜØíŒ×h=J=FG{(ó>é°y‚ohÑQ™!q0§ú‡§XábvHâÌr£ş©|ëµ\0vÏøTæÚÁU¦3P\\ö˜–ÔRÇ˜eÕ]z§gUó]%BË+÷vİ?så¬´Ö‰–ÌğŸ?Z¸‚º­Sè˜pv\nnP´‚ç>)bïĞÈSaPl¿c«a¢öv[%.K40Xå.5OÛ+²”ƒcH‡27N_¦Ì(ó±ò.0b#Šº0§•³‚7&½YR~Sƒxg®¥»¶IN\\œĞ¦ë-T6ïÛqºÀ7o¦~FÎhC4=ÏÀ‰v†{k¸ûˆ ÚÏxûf3E˜gŸCøùSb=¯M5¶R¯ü‹\0"; break;
		case "uz": $compressed = "%ÌÂ˜(Œa<›\rÆ‘äêk6LB¼Nl6˜L†‘p(ša5œÍ1“`€äu<Ì'A”èi6Ì&áš%4MFØ`”æBÁá\"ÉØÔu2Kc'8è€0Œ†cA¨Øn8Áç“!†\"n:ŒfˆaĞêrˆœ ¢IÌĞo7XÍ&ã9¤ô 5›ç‘ƒHüa9›D¨ÑÚ½i†Å1Ò¡„Ñj´`\r\0¢Y¦Õ/·Š2³~Då‰âÁD#¨€Õ…¯Bá³;¬FÜ :ØÎ³Iêº 4N;¬Aç)˜N:ìŸ‡’a„LvC‰ª®¯RÓ¤¾Õ™ãq9&Á”ósºÈµF¼±§1ÅáWÍ¦ótOÜºù2¤Âµ\\¯LÍ9’uèÂ‹£h@<3ƒ`Ò5£¨ü\0õŒ@Ä0L8#Ş…!ƒŠ,6\"#ZİÌ40£*â8¶\r‰{Ö9…êè„‰\$*®¦ƒÊÕ'Éª¶®«ï‚›¨ƒ\nŒ¤#¢“…- S‚7;S8ˆòV7I\"HÖò@ÃXÆOXâã*ô—-CÈÃ-®É”2C´ØûÇ‰šÂ¹rôµŠ¬/)Ac|FÏÁğŠDÊ<¬Èˆ7¤cHò¼P¬˜‚2'ƒtØB°ØÚÈ3ìşŠB’eF>mT4‹Ã°úÃ\"1*7‡ã2ŒÁèD4:£€æáxï]…ÈÕ#6ÌèÎŒ£p_\nc˜îÎŒxDŸËÈN8BÃ26@3ğxŒ!ôÿÛbÒÕ9’£%-£Ò`ı,9%O;ÔC,=&C“­v2—zçv5W½ó}³\"ËX†£`Ê6Ø²ˆ3ãB¿‚bP¨©0xò:8Å9É\"¨æ³\r×@ä¶Xˆ Ã Ş¼\"Ğ£¾ì\\ªíô4R3(±·32#6i\rüäâÎ9©è‘LÌĞÒ¾`Rr6£-4w3¸#“òÌq\"v\"ˆ³¾±ÌâĞ2¢xí)‰¥ÒÙÀË®V’KpØÓk4ã#’zí\$È»ˆ˜Š£ÊN3„ëXŞ¹3)SÌÁWıS¯B¸¤”<aoÕìßÍÍó­^µyr6Í7@ÂH'8¥­bHÚ—·ÃÔ’(BÚXÊ2,ú#(—#!hÖ—K2H7£iTª6ì¢\"¤>mõyïJ÷L•ß‚h…Ò# UÊâbã˜AVÚ\nZD;g„+v\r6İºîëPGÃ:§¿Ò¹6ÿ æclkrŞ~lø–BÔ]Iääß@¤rğÑ{FP†ær]+b@‰ü\"–NË²öÄD<†âºmHëfnëğ%ƒ¸´ƒD,!„3fr™š\\!,ëü·”ZÇŠë9\$h™B-\";ì…Á€M¼0†Fœ&‡K¼L]ú”˜‚İâ!´ˆáôÄ£a Á†qV’´‘í<Ø¨õ~gá9f-HÑ‚¾L¢iu‹&Èš5 ĞÎÕb®i\nÅY«Un®UØwWª@¹¬„±0d.`¸,à|3Cg¬·¸çÈIf\0†s€VL¢\r¥ ®’ó–I’«ÁôYNb GÌ­ş´Å(‰,³’Ô²Ë‚4G\0U:\n (¶ry±7\$Ñ‡PæP1ªU¦âE«%h²¸WJñ_IPä°C’ÃX«<EŠH¤êÏmx˜É}•òÅ33„6©Q¨2PTö	\0ØH»ì~‚:’B(e0Zî©‹,â¤6Šñ¼ò8øÿA<ŸŠ~R\"FÈèKX¤Ê	Ã|hLÕ\"J™Æâg3èxP	ASDbÑüø›€ÊXè¹jH)¤¹Ò˜[šŠÑ½é'õ?8ÑnSäœ”’²(›	tş²àNâ*‘SE¦˜R_?I¢•BæÜŠ‚s^ŠÛaH´1RTƒÈ}›’ÓÈ«b~\"ÕÀ†0¦‚5g&'îh2rDê!¡ÔŠÊÔŠJ‰Ô¡Ô|„I¥Ìgßë-Á¤‰¼0éL\0IE\$_C÷Ål¨ihÈUÂDiXÚTvÑğ‡ZZbŠ[H¶o‹\nApi&Æ¨ß	‡!y+˜!@'…0©F×ëÀÔŞäxÚóFñ’¿V`ƒ0iîöĞV Ú	y†rËÚÙÚc)xàSpDÔ›¯ğ@‚¥D3±7â D®¡ªi±7(øHêì£±qÌ»Ë;\\Ìa’g%à¯d’^C#à!'p’1 GÆ ğNÂ@I\nXßìx™\$N©Ü'–´Ã¡ŸNÄó\$¦àÀPV}dÎS#¾],â¢\"ÖÍ‚›£;~¡y>Kñ<²5>´³Y™	è‰œÈz¹ëm“•„2¹9'VåQ=írwÖ—/iu0O™ùÊ(,÷×>‚Ïú:î!W°fL#Z7Ö¼“A§±	',E‘ã!rVüğëLB@ê¾*…Q …Fvµ{,(Záw¤²\0ÚêÂ|˜6`|-ä>õPã	è6€ ~Ãxb|ö?“<}œL˜Y!ûV¼‘ëkÀPsm\"{–ô£k~{uÎu¼‚6¢Ö”3;=½0½`nlæ]ñd-³BL&m‹pÉÀ×‡Ô.h†ä”ƒ‰*šº3[±[]@Ä±QæCéÀèwdáS(×®¼‚¡já6\$S~¹aŸã¥ÌğöyÙ )C¨•NN‘A9ìr´—u>’I!«•ôçc3§_*@ƒ.2Úƒ*JwBiğnUHœ)®öÔmàÚËx”æ=Ùprc¥'¸Ô“Ùn;è¤Ò‘CˆŞƒÍ9j\r’ë·™Ã>æÖ‰#€'¼u¨§ß\"·~!õø0Óû§†1!}ùb:‰×•¨Â¸cyq)¹¢cÔ£Çw¸ÙHüŸ¡ğTÃ¹õ–Ôb=w}ŞÇÀ“\rè=é™3}Ç„ÇÏ…Ùú@ÂÏƒ€î0Ê`.­GååœŒÕ@+Ä¯M©±eÊ‡°ßÛ3äØ„¿RMÍRìSå›¯À°g\r½n«œƒ÷Pªî•‹Å~%ÀÒêB'ÀÙf¨BEÈ9£,|\0ŠaF\rÂXúï#°af5m„&mpˆ®Ï|Díog>Ío<zDó#Ç¬ê'±°BzÌ¦-fôÍ	ì0@¦f§2”`ògd’G(>D\$Bx/À„nÃ^a†Rd°Š¢ ÚI0–@Ä&j|dîá‰fDğ®\$)n-FV&,Î‰@†Bä\rÂ\nmä¨ËúÊÎ„ÃÌ\r\"àÑj8Ğo°ÑN•\r˜¸Êb¿…Áå0X®ñ®püu°µã€uéüÑ·'K1 {‘&ápRlÈ¬j'pOÌ6w†´øÑ?ï0}.âsñ9 'uƒ¸l†sqRî£=+¤¶ÅBãCÍPRâàĞã,[çAq3‘ŒãnO.Aã¶H.\"#C`dfà}j¢£)“¤ìĞ%¥>±J\$xgâE¢3¢’›ÆH-#n.nÑÈ¶j&\rq¦è\rL1	®<Yƒ>(¢c0Œ±‘Ì¢‘zãî âCL^‚Ö>Z_Œ’6nºãÅúŞ¦ÁğJŞä\r…’8‡’=6_Íí\$m,^Gy1'%c÷q•²`%QŸ&‡‘&(	\"#3&ªm%%ù¬î3 ¨™ÒTĞƒ,ØA\$^„ÈŠ¥qÇÁFw²?2¨wr­#M+1e&íh\0ÜhDÍ'q”32¼w İ,ÇDj2Å,’~êRĞw2«±0øGÔ>qÀwêxGˆ@ò¯#g€2üA³\$¦Rú¶Ä³RÛ3x3@òØñ&£23	2qí.ãè,óÑRŠ3óDóC2§541Ÿ(K/P!H\$.C#Ò¹4“VlF1“j”®,ãèåNc3óI7Å'6c8SE(JåîVM“LâÓ5#&ËD ÙÒr%Dà?\"ÀÔm%ÄNéˆüNSµ1Ó-3¼N3²N“n@°–+)¬›.’´kCF­2FĞ3¬D_†<ğ\".–\"ÏçO?m,ÓcşC™@Jb\r‚àØÄH'®&\n”A3ôª°³ˆö¦óq“1ğJ\n&tJsw1é²€@l¢\r€V\"£Ä•ÏÎ(`ª\n€Œ pfb2Jù q~M’ğ±VÄ?0äÏkHFot‹EêÒCb2#n)DÃ&	£f—Â%\n§½\0002cIFw9²ô›R(9ƒ£ğ5Æˆ Ìé£ô-èZƒØ½ü´oÛ-¶&d¼=Ã‚,‚l@Ş,nCHÉD˜%îí’PÆ'4IÃÎ÷è1Àd	u,Ù=;‚;Q6T0ã\$ó­TKˆ9Mã\$D“UL<;ŒûÅDiçF€í†ËÜ7\r˜v.Âr'b×	pÍdï†îÆ-BP\\àŸT‚GTÓU6,1Ä\$±÷(ƒş'”¾4uÒôÀŸè‡NÍ&SÌÓ…øŞ°èi½SeÎ‰)‚v¨Xßì³m¸;d =ÏR"; break;
		case "vi": $compressed = "%ÌÂ˜(–ha­\rÆqĞĞá] á®ÒŒÓ]¡Îc\rTnA˜jÓ¢hc,\"	³b5HÅØ‰q† 	Nd)	R!/5Â!PÃ¤A&n‰®”&™°0Œ†cA¨Øn8Á1Ö0±Lâ³tšhb*L ¢QCH1°Öb	,Q^c¢Š:A ‘¼Aá0»¥ÈAzŠá\rÓs|„§VÚÊ…Q¶\rBÂ\\nfFËdˆ+ã•¸Í{ ÆÛ-ÔŠšN§˜‚sÈMqÈfœó!&JN ®\nÂ¼v›Ãkk¥ünŠ»RËw¼„ äN!Ñão*)ÍÌ'cL,X7°Ô ¢qŸ …è|9ƒ¡æ*›fãyŞ2CŞ9\$\" Â:#Â9Œ¯¨Ş2o€Ş: ƒ¨à8@p ác¼2\$\"(S©‚Š¢ìárÂ\r¨3\n2õ%±4F¤E¥Ù>Qs9Œ#¨tœiê~¦fFÂ®qévI©™vH½q@<„;HNBĞ:¢¸Ò	²P@6½CÌÈÕŒàP¨7­Ë	#BB~“¯ï4ÊPË©vSÍÈò…¥(;˜q\\Ú&¢…l( ¢…K†!˜Å\nˆGo³D64„;†b!ÅDåhàí#D™ÔU%Ç1|ğ]ĞòÈÒ0ÀP‚2\r¯,B”(9ÂĞÀå\n#Ço*šŒ<Á£¸Ò‡\rã­Ccœ;…\0xšÊ3¡Ğ:ƒ€æáxïy…Ã\ry_@ÎŒ£p_nÛãÈ„IĞ|6ÀpkÊ3@cl4ãpxŒ!òB,®í4Ñ§î‘N®¡J¯F&t¼1î£t½¼ÙK\"(#­Ha••Ë&îB¸Â9\rÖr\nŒŒ8ò:¡@æË±pèâN\nTÇ/dÉ:F’ÍÕjˆˆ,vL¼Â%Ï  ì0ƒ¨Êóã2ìhº!åÙR–Ú´Üˆ¬&ÚQÔâ¦hînY~Ë1,(1¢Läa”N]èØğïÔòÒ÷FõCHM¢ñ:ß.\r!¯3….;U¬>Y:¦ë,åM¢ˆêa•1ƒÒP)Ö·Ó13h‡Ä+ÃbÕ\nbˆ˜HØáMÃ@Ã,kDª.!Šb'†Éù}Ywç ‰.2É-Ã²4{zIu‘¡£–L–ú×6…Ûmò¶k¥^\nVÈé_ ¢\$•,:r¦RXë¿=Š”©t¤:`|m,Ÿ§¼nÚèB</i‡<FÒN“8uhQq°eÌ«<\nâ –ÄØ©!ƒ¡Ì6\"ƒHg„!–äˆ*D@¡¥  Øƒ`ÂõÃøo Àe\r7,Ö\"‘@RuAÍ€ØC\n+f ĞŞƒ2œ\rÁ”†ƒÒ(ZYm)Eôa‹RH¸t&ä\\ ´Òøl]z–,®yŞ£uÂBX!ÇÑß4èŞWšÜ!é\nãBI\n LË`õ!@ğÄC<eW­°Àä ÒÎ\ní^Æ0ä¸CO\r!‘_®0@¹W:é]kµw¯æ×ª÷”À¹}/Åü‹b,L\0ÜÃÈ\\5\$!AÎ¨\"l(éä'äµ\$¤´N/Ã¤iÉ«GrQQ‚éG3N¤œ<Ö;èQÍÄ¹2è]K±w/ä½´¥@ğ9/µú¿\"Zı‰Ëù‚ÂÃ&}ˆ¡\$³<6ÃW¬Dœ»4N)½bÈ\n7‘Eì‹˜‰Êƒó\$%¬—îÄAÖ\r°Ã Ğà€\$ğm­0†f‰'Ö\"ÊY˜:ÒÀØÒÑHZÄ8“ ÔL‹¢æ•¹û¶H `ŠL£bé&u0aª1&Ñ:±t-Ğ P	@“·â¼ÛD»å\"	,’½âtˆXŒcoÜÂG¼i<ü3Ó5¸†PŒ<XP•ŸÚfOcœæÆŞ8FT\0Â‰5hmeÃ‚C˜Pnin!Ä<À©K¡jô3®º[QK¢AA„…2¤¸DNê1&¯@)hŞfÔ›Ê¾pH`Äi\níVB¬:ÆVü…\$*¦†îªYyºvÌ¨.\0¢I\$°ì¡EØ£B”EÌJóV_ß-ØµÔ¿“\"hÛ+¹'9Åb…-ù\\+È¶á‡PRHBI1p2J»ƒsA!Ö	s\$ …2;²‘|TRáOĞeeB(n¾ SBÇ\r)I\"ÄØ‚ğ Â˜Tªp±7;‚DÛrDU¾52LC®Á,%Än3AnKC¤İ¹„3RL\në¿)%-\"_z´[ê”ƒ\"8j8¤|8RQ„ÁR²›w9ÙÙ{ÁJ©tt}pºœc¨…µÇ\\HBÚiK/,²÷\$£.EîeÊ,ª5¥r/%ÏR#ïÉ­ÀÇ”w_è\nT¸úÇ4Ü˜ÙsOÂ5›Kbß•:^6ep¤ÜöÉHûœÒdD¤\$Lş1Lg£<¾™mó%\nštºav\"Áx(…¶èÍVô^›İÖïª)h©B±{~²ï›Í„›‘ìk(„#5LÀÓ3 ‚DHp`V*É¢eÚmc}u\rP[lâsº\\Áªvé Q¶­UhKÅÄŸ—†ô+K+œ\"0óÆv˜½«ğplµ‚‡0Æ¹¨fiaN\nS[T[¹wÄfÖ t\0­Ôàz¯Ç2‡s.Ìî=W1¨Ş\0 ’Yx¸t“¸+}±Uƒ(7-°ˆrôrtR®ˆ(úHbä¤uY¹•±Yœ3æ–øœK«›‹6ÀËÒ@TÌešÄ·<“¹Tã»)\\›”W–ˆĞCj	›?=†¹×Ÿß!/³›\"÷Ïª4*(æ:pàh¡{Ê•+E¢•ĞT\n!„ˆñÅÖ;A§ña¬T3aÛQsâi‰òÉƒ\nâq(‡ß2\$‚\0áM·UY‹[HÎ“…–bQßDù„,G0¤HŸBBõ¡hÌ¹áYCı/§d\0„È’ãæ8Ÿš\$ÓWš©B¡&.%2µ…\0»½Bˆ;X†Îy/ÒÊç“ğpÊµ!×-mçÂçÑÌg“õk¶Öì6 UyÍì™É¡>sDşnoò|¯öM/üäˆßOœÆnêaV0‚‚Îònæ©^dJLCˆ,j:aZß¬òeÂj(¨~B*ç„ÌÖI\"çªØ·Œæœ€é)&ÑÊŞ«Cxş\"ÆÖ(Î\$.HöA#'ªy¤£bù‚f»FÇº±öŞ\0Ë…,.£˜#ƒ®F#äU,I\n^¸LníH¬„#btî¢!D.:eat#Ì™‡)j)F¨oLöDĞÚ•ìÒj¬RĞ°nZæÂ :-[®ûì¼2#€èÏıÎbW@Øè®¼\r,…ÆÊ\r¨šĞDævçBLpäW(\\À%®¤Dº×m0QÄ—\rÄÏmM—Nô×`™‚Oñ.{WĞpÄ|Q\\{Ñv{q|yG™¢/1zU\röLoI\nú@E´WÅÂ!Ñhn‚.öÃ:÷.Œãàè©Ãma¢ŒÑğˆ0Œ:Cr\$1Æè‘ñÒÈcRDLúK\"ş%¬¬¢…dI\"H\$ÄlE\nQF`¸\0ê\\1şÃof¬æ\0F/-D)ŠÊÆ6ÌL3ƒº\$ªÌëšIë.œ1ØŒÑÜœ0i|z‘‹Î¬èR ãæff±FU\$.@›Æh)˜şQrÖr\\ä2s&1ãäŒÉÍ&âË'1pÖL¼€Aqªzñkwñ|×C§)Ò¬çë%*‹^óFç(Ò³*¯R«A_\"\$æªƒ†íƒ˜F	/p0ÎÆ`ìã¶dåÂ‡âd¡Y)q¹\nèŒ‘q’S*Dx~Å}*ò0y2¢{ 2ÒPzÇ°ÉP9îpï'½22Ãï’ß0ò­P³\n‚*;jŠ)¶±Á'³ã8·GûP8ZR/é50§±5çø/ó:{ÓtËÄ¨ô’˜µâ»5§½8‹‹+’È¸2*îó{9e&é\0Ö•ä¥¥ú>°¾¥ä@sŸ:g”B Ä³®lŠnò½;³©<Ä.˜ëâB&ÂWç´ê…’Ó¢İ6Ng>î¨)SŒëñ?Ó•?´=s5@û@ÆÚV¤´W¥+RË>®ˆ¼NÿOI6q»B\nQSşï…\rB©2L„Í\$CÖÅ) ÜQú»Ë²Ò&D#cd}£lMÍê`W)~ã¾ØrrùpzIcí´B<L¶½EN'PH>h1şª¯™0“(J œDáJ)\0†F*XÊÇš-¾KP®IÍ`kB%6d\0002\"íÙÌH1Ô5ä¾R\"\n ¨ÀZe«”­\nôLÀ¢L0SÒB5Åf\"GŠr”ù\"Å=+‡Ö¨Hm¡Sg51i¢kLg7/KõKÃà&ã~mbÑÔöSsœTp7¢ÜTëd<ÀÆÓñ4vgjĞÍ-¨ğíğ…5b;DäœñµPtÍ’…&hßHg`\rR%­á5qKVñáXC& @8U~w#°9&c%ælorª9•	T†:ò¤fİìØK¬»\n\nC4A^\$TRÆúÆSšcµØ¡uÜ%bZOÑç\0ˆîÕ¿\r@M¦Rí/nMµömlîaro+ËZ#Œ+B¸¶ ä-pÙ´Pj@ÿÁ^-`˜ÜÊ±.CÌÒGÚTb0»°œËÅ3_Œ25ªÓVC'Bb< ÃX‹Ö@ŞÄ\0î¼lí«ë‘H¬ÛÃPVtVí:mf´¢àáâ"; break;
		case "zh": $compressed = "%ÌÂ:\$\nr.®„öŠr/d²È»[8Ğ S™8€r©NT*Ğ®\\9ÓHH¤Z1!S¹VøJè@%9£QÉl]m	F¹U©‡*qQ;CˆÈf4†ãÈ)Î”T9‘w:ÅvåO\"ã¨%CB®r«¤i»½xŸ9QÉ÷*ÄæY(cÈ—B†«/Î…òF:II±Ô¼M*°s#UÔ‡5’ñzN\"\\ÉÔ¥2s&Ö‘Eƒ¡~™„ª¯·øã‘~¡&!ı‹•r¶s®Ôû•kŸ„Ãk¶=²ÙÍˆÅBQp”§gÃLBU·Bƒ<¤:ê×B¡^¯êêˆêqTçO©])DÏi_”Çäm¤Ì”W¹‘ˆ*½s”\níç#Âñ¤‰ùpV¹IÌD•')bJ­ÄÒpÊ\"©ñÊ[–MªŒø\n.Æ¨ñ>så±ÒK–‹‰ZKœåaL„–HAtF4ÄÙÊDÊ±zH·\$ââC”1*r“eñÊ^”J±f]·+‚< ‘E	ÊL¼´[œ¤¸¿Ğ¾,‘Êú*ÄÊ¾^’®{ô@œóT—6ˆ# Ú4Ã(ät—dÂNR>ÏÄŞ“—ñY\\Ë¯oëÿ\0¥IdÊù’kq!\0Ğ9£0z\r è8aĞ^õ(\\0ÎÓÄô\rãÎŒ£p^8#˜æ;Õ£ ^'ó´SÄ\nté3Ntô˜^0‡ÊAÒ@3DYRsQèé0_å!tÜ’g1<B6t9(\\µwïrä4_#¤´B]—V£ É;%iLr’\$PŒDtHäw«ªúÂ–eE‘}9Tr‘EAÊQÖAO“ñ\\R¤yŒZ5¥!—·–0MİD’áÎZI¨¹vs‰¡zFœåé\\‘ÌIu‹³Ê~ì‘„‘¥¨ñXsZöÉtÏÜ{ˆ4„’\r\\U¸ø¸¦(‰—Â]»y&r—û„ØÜ×äùLäÚ\\œÅD¬^bñÜuxn»¾/·ÌÏ¡ÌSGAM1³lë?9PEÌûÎÆÎZ10ŒW0råÓ©½—W/H#»¶Ñ d9p\r£¨æ:¥{Lƒ¨ä7p0CÂ<‡–X|]æcxÜ3\r#?l2ø6bn9„Ç§âü;Çé„\nÑ-.•şßWï{|#	©Ê6ƒ’Æ²”Òt_œ…Ñ¤N*ÿ;4Ír9H,G@´D¢°½óL!ÉšRH›¯Ôv!‡H’.‚@G,‚+Ä©”\rDE	÷òçÑ”‚|tDXN©İ<‡(+Å¸èt	‘\"MJÔ7b±J)e0¦”âT\n‰R*eQZ­UêÄ†G”C iyJì@+ñn E‹Z:Eµ\"tQáôVi€\"\"hí9Ñ4/ğXÒAôØRI_L(\r‹(à'ù;‡ª]L©µ:§Õ\n£T¡İSª˜Z«r°VA”<Ebâ’²W>d\$%cCåÍĞY‰RN„EpƒÂÀ\\Ar!G(ŒÏ¤_ˆXÀWÄƒá+®6Ÿsò~Ì ­ƒ˜IˆÖ¬L—QF+PpOÂƒÆ9ÄØ¸K¢1F¹ÁZ|£²G‚ˆ<S—ÑeÉ{“ÈLÎ3/“z@\$º„\$øåòèTE¢q£Á\n\$„˜”a<9„p¥GbÀsˆ–èg8«óÈQ™CµDÖ>FP²FÎ!E,Õbé´.8©^\"€^@³O<…yd¢b…ŠñxÃE¢†\"ˆLMRæ’1Â 0¦‚0 \"â’‚Íò6#¢îBEg’bü9Dl0 [,1~!Èñ \$Sì“’’Vˆ‡0®«É‹´ÄÄóMô¸E¼'«6ê Ì‘q\nÕPr©u6N‹‰ ³Es^aFÅ\n@P	áL*=ÕHXx¤õš9ÁL„‹£{ĞÊX1JÔ÷H…gé±T:(Ä§™=B6UpŒ\"\"€˜×Âa=%æŞ»%6 •’Áıs4aôŠA,zÙØæ	XW‹Âp \n¡@\"¨n}Ñ&[®‹„½a©u/Ï!¼¯#¢ı3Šf@\"cÎ9G2osF@¸D]ß‘\n°§g\\ÆS·FÜ_JGgXLÌ;}s©Zx=¹7¡Êß0¡ÙâmÇ9%×,òX«£Œ « ¢!¥!Yî/eB@åbv	Æ%^›üNih­âàæu¹¤#·,şÜìCd‰“\$â„sŠäGVx‰:GS€˜Õ@e_¡À6PÎ1øsjbK†€ŞÀŸò•¾ºwñ<%’Ä]I\$ì®•ÖvKğ\n	!¸4' Ò fA¼6•f`Úi®\\Bå—Š-GEĞ*ÂmCŠÜÈè·+â*Ú\\k‚}a¯„51( zˆ5çUî#ÄŠW<˜Yx,M_¬RÆzÏ™úK/ĞÄKˆ›E¤M‘&/¨‹¢Ğƒ!¹–ğ™›;Ö‹l¬%»ò#gAûºÁP „09IÚFSpŠıçOX™_kô‚\rÖ&ñÜ¢ŠnMâÒ#4RKóx\n<„ºK#–bÎ0\"m+d‰®™»¿ŠFü3eëyÇÙ–Ä?›ÆSoæ0gÚ•õ1ë´— ¢ DµÖcª×T“‡‰n¹5³áb­ì§°eè¥a¢ªß%]d‚¸e\\öà”2F1É¦×£µ=Ğ{@¶¢¸\nÖb.Ä+L[ktââ#—PF£˜\\Kl`L…k¤Aë<uN½ñšLÀqcDi;–”Á\"Êû®ò+¿uíùTÕ÷½¹ü/‚C¢!Ğx’8jïNˆ˜‚9Œ'ÔşÇXş:ïLEÔ#Ù^¶ŞzX¹èé|‹.(sÃ®=¢Æ‡‚U‚ú0‚:­Ïá£B¼œºCv?\rŠÄ3‡@Ğ\\RñåLÿ&}_‹Ê¸x¨,Ø¯'Ô}ïiı¯/ô_Şñ^kæÖñ÷<f^.›óø¯Zİ?`@bÀA7‡\\3„¿Ô¬oµú›ÎfàN¯ĞÊ¢B¸á(î†õÀ\\ğ¹Ğt#(Ò&¡\$š(¹HÃáÊ–©n\$Œ‚3) šA š‚Vtoj,%\$(¢Ëm,`bél&f®¡p9ª@õïf8¢™ğR±ğAÄ<5‚âÓĞÒm*åÊıââ³Í8rˆúıìä]p\n:ğ®I0\"ıP¶ÇÒı-jÎÌè¯ÈPtrÂ2ıĞ\\gë\rPº^Ş'Èñ\r¡sg.ÚpğjfÒ.¢Ä[ƒ6JA^o!\\ß6K¡\"éŒ5áÎ­ÕÎàÁ¢„q§r/¾Ñq&ÿ-†±(r6Pìs†Jäp¬ªì:sïÕ†LÚh#M6ĞV,Q!\0Ç&Ãñ8r&ğ!/±1T^xÃï£ñk‘—M±Šô&,MB­FRÅj\0Ä¥b\0ÈĞ`à´x‘«àÑ1· Â}„õm@Õ‘°z‘ÒwTÕ\0Èxn’ÀäÕMY1\"l©meÅÇ -a oÇGBío![Ò×\rg!R\"çî¢Ed[qüÊ¬xòÑª+q™\$2<0\0V¬úï¦† X3‚âA>Àø5\$rÃ®f7,XêËŠ(\$x.!\n€\\(*Áw'd›&ª@ïî\0 pà£\0?L¤¡gÚ\rƒŠªæfá 5/0G)¼ıä0ä°h–éœ+\0ª\n€Œ p7Á,LN\"ÿíıÊ\\1Iò!bÊ&D#´çLó\nƒ\\/AîĞ8À…\"Ê7ã\nØÍ 0¬êcÇÒÓĞ¦J4Htbã3S8ÊkŒdš«1#¡÷<jä8ì\nêDñÏ£3aX¿“mÁI'Ám7oBüğÁx(Œã8j¦©ğ3ââ(ÃV£¦ZÑ³@òA&ò‡F+Ö½­ÑÏg;ØKİJDEdjäO–Zhá È´\nÀÂ`ê ÚŒÂ8©bÂ:sX=/<[Í\$ÑBBKóe6‡=7ù)Á\nêIRûC²³rÀP“7Ã²ÃşsğÿsµÃôÕ\"äXùL"; break;
		case "zh-tw": $compressed = "%ÌÂ:\$\ns¡.ešUÈ¸E9PK72©(æP¢h)Ê…@º:i	‹Æaè§Je åR)Ü«{º	Nd(ÜvQDCÑ®UjaÊœTOABÀPÀb2£a¸àr\nr/Wît¢¡Ğ€BºT)ç*yX^¨ê%Ó•\\šr¥ÑÎõâ~<O¹Töw2É\$æN\"]4;™,™t(i1ÈBŞ¼¼W‚°Ë*‰=’¿`0XL6!BŒ¥9J‹íÿ\"X¹Qê÷2±æM­2n”eÊ€Eàğ¸|N.:åB,¨‰ˆ÷‡S9×+Ç:éçÇ:2^‘“Ê§¡è¸zÎ­CVéŞ:á[D*¥ª@S¡T‘ -ºîI8ªs§Ô®”b¿ÜR)MÓ:r—EZ„saZ¥yµ—	Vî+JáPíœ¤A.–ÈyZî¶äYÌIÁ„)\ns	ÎZ‰ÈæĞ¢ÊÊ[ºª2Ğ’¥ÂˆK²D¹JÀç12A\$±&¤ºY+shY+\$j[GAnÈœ¥É|¬’¯k8ÃÀ…YÎY—qYb¬…Ó\0¡“%B<\\gA2»A°yD^KÍÛm¡Év”¬‘`\\…É\nsÏÔ\0 ŒƒhÒ7£‘ÒP	>\\°DZ\$EQÊJ‘í+5:Â	)	L*èFƒ@4C(Ì„C@è:˜t…ã½|4mH…Ãxä3…ã(Üæ9ö0È„IĞ|t(¡B1Ú1Bã|¥\$	qõA2,EyÎRQY s/o]7s{}_ˆ©En’×û°ËRt96W=¥iLr’\$PŒ\0Ä<ƒ(P9…,‘XBJ7‚Æ²¬évtåÚCÓÄY+t¬ŒµáJRÍ¼ñtİd™åéÊ^÷6C¤Éâf³œ…Ùvs„|¢s—¸aÌGP&‚–¨d1TÌ\\xêZ—­àP¨2 @t’¥¼S#Ùr²N#Ä*½/³Í!AœÄ~‚)Š\"`AˆºkØs\$œŠ³¸®\0J_»äÃÉò³Ó{{_wzÂwóÎ_7tÃÒ/vÎ„^´D|3…Ó¸]–ÈóûE½Ù]#ÜùÏĞï—ÿM>tEGQx]Wf&9„hê9íÕm­Xƒ¨ä7¸0CÂ<Ü—0\\zÃ˜|!ãpÌ4ŒşĞËò‡ÑpAGÅß9ÎS0·ì9„@–Sâ}ÿ A\0³ÿD„}¢”V!\nS³_á°:#\$hÇH›G@M;QR”Bwéô]ŸÁLˆæ¢\\Ö´rºDq0J¬t!2rÅPÈ†\"@£á:D8[˜Ğˆ‚^\" \"‰wæ„B	ñĞ+éY>‚¡F(å ¡£¡\0BŠâlš„@‘6âEVªõb¬Õª·W*í^«õƒ–\"ÆY(†GÚC i}«Pa½Å`¾.‚ t¸R%„8çJŠL@—Aı\nPS«>==Äf,¡‚@‹+~ ™8B \nQOè9Iy2'ù=ŒªÁY+El®Ò¼WÁİ`,(®±V:ÉYm±Œ†àç%V¢Ö†¨Š‹*ıø–\$0J\\\$Ës€PjB»Ñ-\$dœ¿}®_–A!«€hXĞŠÑHˆÄkw&b£šHŒ9bDRBÃœM£¡ sÉ0æÂE‰¨C	‡,>¢|[˜“@cIh™\"¤Xf\r0‰i¢í.)§-0 \n (@zhp„dêGJ0GÉ	#6‚«ŠT2,8‰™fºŠ@B¡PˆTÓèHZ\"M	£:HèBŠUL©º3H€ÜqRš…\0¼Uk€Õá/G0˜äÌGƒbŸœ¼Q7M¨E8´è“\0†ÂFĞ7†µ”Of@S\"Z˜	‘xm		Š¢XW lXD1\$¢£¤‘Ì+…¬*\0šÏ‘8 	2DL3³<.‚\"˜Aa<'\r™Q'¢ªÃJ\"¿ˆB„Ç0±Rlt‰q8‘DHæœÒ0t‰ÑDR‚€O\naP:aH§‰‰=lbl™ÓÖù\nüÕ2Öû*fj[ÙµAU¦Ÿ±\0&¡€F\n@•‘!gfY#„	„ äZñÈšSXåMµrPÂ`%‡ ¾‡B4Z™!@(IšR	á8P T +‚\0ˆB`EÂLyÒ†\$hç\$dxG¸rÑq#n\rÈ]7FpÂL•|;'lîóÂJÈ(»+àEã’)á(™=”&œİç,PGœHÑ¬„ºk:xâ­àºs’h™£œH ÷ZÖ ‘Š=¢¸×£’\"Ä\0æ¥S`atPÚøaF¨åD´‚¢èI	¢şrÏÕèÉ!¢‡6Á)äÎ¯ûàMh¨§B¹JeÔ‡FN=07¬ÊÅC€l¡G‡0Ã±YAÌ4ğèB+UlTïÑ‹Uî^á\0‰3Y‚q,d…SÌ1<CphR!¤:=\0Ìƒxm!ĞQ3ôº9úûrƒŸjmb±€‡0º!…¢…ß¶6Ğ¹Æ&RíŠL€‡NAe0×©‚±”=êÏh§Òı&áÊğà‰·cì–ÆX«PJCRµì{Eâ:„z\$^3ö‚»²«ÃB‘Nìãµ2‚h¾\n!„Ì~–ÅÇ1œ¼RóhWùü?Â¨ö1@@Áb´PJ\rÍ9ˆ 	á-UóêjØ½#¤O‹óBfmp‘q\"ìRUZALüFŠM¢wÑŒü7pæã¤\ndoû@Œ^¹‹n™‰ù*\"»†êÊ³·á:|ıä ÷²'%äP“„rˆ99/ğ¾;WàN&Äİ\"¤À 7İ5y^á3÷_èèÄŒ³ÁuÎ’‚ñ¶ VŠ\"<¶×Šóôçôÿ’#^ LÜ˜É‚ÃŒi«mètˆ4Ü¶<Ë\nÒ_ÅÎ#Òzû²6Ê¾0™éaoò4`â{ë0»EöE—‰É§­ää—5`‘¦è_Ÿ›Fşƒ…Â_ì7–b\$Ïµ‘fjTT\nÖlÓ#ÖEÀ~=ˆ¯vdbÍ\0Ë\0Ğ\0ÌPşÂ<³b<ı-²_¸Ú¡x¨@Û°2,BÉ ‚\r€ÎXÍ˜\r\r¤}D\r©|^ânb<ş¬F}€Ü˜’­U,–8OÉïÀĞŒdëLPÊo¢àì­OÀıG)Ã~Év‡’u†şÖÇ:ú0s/ÚyP¨×ü.:ì¨ÄG\\v/˜ñâé®†3ïš®¤ê¬üÆÈKşÀ,°­§)màÀ¢ÊĞõ©BÜ\rÄvaÊCÜ¡P6Ä4©ºRa#án3IèÊÆ]Ğ<d…V¯®ÜÇf½±›ê–0©°8!ËV!á(ÚÉæ\$ÇMñ(©Ú‚-İâÀ±7-Œ™Ã^6-Ö;#ZÃ¤¤’ğ®`F7°‡	±ˆØqá-ˆ7ÎB·\rƒ¬Ä’ğâ‡jvámíÓ&›q˜ÊÑ¼w	CsgsEàÇ\\_'8¢ìÁ^h)Ú-Á€^ CŒ(°'M5Fµ…ø(! Gc®E ÒñÊİ!Êg®<s&%â‹!±¢uÒ\$h3\"£‡#\nÌ,‚'ğĞšÌ5!D'%/ ó’R1¯%’3&’LÓRHş1ÂäRs!åù'2;ÎŞ€ÊŞÅ^YÆ,¥”\0ÈÚ\0à\r>|ò‰(ÀÑ)\0Å)G¾‚…#*-æßòz¯)nüß`È|ğBc äß­ÿñ®e¯Î%ÅúáRàM²T72èã²í&QÍ-ÎàĞ¥/.\n2D†H¤’n=iä+«³.S+ÂÁ.ó1£	œÙ@ÈuÆh&®Íã\\x!D=n„ía£M i²	&+šœ\$V´¯Z@!H]¡F¢|¡bíDB!k6\\çÄBû¯–ä6)\r®ª4!¢Azà†‚ Ø:óš;£¶åâ^7lIê\r\näa1]1àª\n€Œ p:”Nğ†wjŠíJ¦â!¦p]ØĞ®^|pø#¤23=úâÍm“¼1P¦†NA@êŠÓ	>Ë0‡Ã»AçÍ#s‹OæÆPêü¯Àz,sCÂ:y/Ï6aÑ6¯¢üA`]­h¼p›aSÁ`´bşFû±óq•¢ÊaÌi&–#Ğ2ÿ0n,WĞ.ÚÔ–Å´’©ÏNÂîáp2A*£º`¬ Æ ê\r©B²½ônØDæ´ÍÆİ\n/{C‡DDÈ\n^C‰¢ÊcÛD,|U6£ÚÁ&/†±B<)Ì‰Ø-ïS0Ğ^À"; break;
	}
	$translations = array();
	foreach (explode("\n", lzw_decompress($compressed)) as $val) {
		$translations[] = (strpos($val, "\t") ? explode("\t", $val) : $val);
	}
	return $translations;
}

?>
<?php
// this could be interface when "Db extends \mysqli" can have compatible type declarations (PHP 7)
// interfaces can include properties only since PHP 8.4
abstract class SqlDb {
	/** @var Db */ static $instance;

	/** @var string */ public $extension; // extension name
	/** @var string */ public $flavor = ''; // different vendor with the same API, e.g. MariaDB; usually stays empty
	/** @var string */ public $server_info; // server version
	/** @var int */ public $affected_rows = 0; // number of affected rows
	/** @var string */ public $info = ''; // see https://php.net/mysql_info
	/** @var int */ public $errno = 0; // last error code
	/** @var string */ public $error = ''; // last error message
	/** @var Result|bool */ protected $multi; // used for multiquery

	/** Connect to server
	* @return string error message
	*/
	abstract function attach(string $server, string $username, string $password): string;

	/** Quote string to use in SQL
	* @return string escaped string enclosed in '
	*/
	abstract function quote(string $string): string;

	/** Select database
	* @return bool boolish
	*/
	abstract function select_db(string $database);

	/** Send query
	* @return Result|bool
	*/
	abstract function query(string $query, bool $unbuffered = false);

	/** Send query with more resultsets
	* @return Result|bool
	*/
	function multi_query(string $query) {
		return $this->multi = $this->query($query);
	}

	/** Get current resultset
	* @return Result|bool
	*/
	function store_result() {
		return $this->multi;
	}

	/** Fetch next resultset */
	function next_result(): bool {
		return false;
	}
}

?>
<?php
// PDO can be used in several database drivers
if (extension_loaded('pdo')) {
	abstract class PdoDb extends SqlDb {
		protected \PDO $pdo;

		/** Connect to server using DSN
		* @param mixed[] $options
		* @return string error message
		*/
		function dsn(string $dsn, string $username, string $password, array $options = array()): string {
			$options[\PDO::ATTR_ERRMODE] = \PDO::ERRMODE_SILENT;
			$options[\PDO::ATTR_STATEMENT_CLASS] = array('Adminer\PdoResult');
			try {
				$this->pdo = new \PDO($dsn, $username, $password, $options);
			} catch (\Exception $ex) {
				return $ex->getMessage();
			}
			$this->server_info = @$this->pdo->getAttribute(\PDO::ATTR_SERVER_VERSION);
			return '';
		}

		function quote(string $string): string {
			return $this->pdo->quote($string);
		}

		function query(string $query, bool $unbuffered = false) {
			/** @var Result|bool */
			$result = $this->pdo->query($query);
			$this->error = "";
			if (!$result) {
				list(, $this->errno, $this->error) = $this->pdo->errorInfo();
				if (!$this->error) {
					$this->error = lang(21);
				}
				return false;
			}
			$this->store_result($result);
			return $result;
		}

		function store_result($result = null) {
			if (!$result) {
				$result = $this->multi;
				if (!$result) {
					return false;
				}
			}
			if ($result->columnCount()) {
				$result->num_rows = $result->rowCount(); // is not guaranteed to work with all drivers
				return $result;
			}
			$this->affected_rows = $result->rowCount();
			return true;
		}

		function next_result(): bool {
			/** @var PdoResult|bool */
			$result = $this->multi;
			if (!is_object($result)) {
				return false;
			}
			$result->_offset = 0;
			return @$result->nextRowset(); // @ - PDO_PgSQL doesn't support it
		}
	}

	class PdoResult extends \PDOStatement {
		public $_offset = 0, $num_rows;

		function fetch_assoc() {
			return $this->fetch_array(\PDO::FETCH_ASSOC);
		}

		function fetch_row() {
			return $this->fetch_array(\PDO::FETCH_NUM);
		}

		private function fetch_array(int $mode) {
			$return = $this->fetch($mode);
			return ($return ? array_map(array($this, 'unresource'), $return) : $return);
		}

		private function unresource($val) {
			return (is_resource($val) ? stream_get_contents($val) : $val);
		}

		function fetch_field(): \stdClass {
			$row = (object) $this->getColumnMeta($this->_offset++);
			$type = $row->pdo_type;
			$row->type = ($type == \PDO::PARAM_INT ? 0 : 15);
			$row->charsetnr = ($type == \PDO::PARAM_LOB || (isset($row->flags) && in_array("blob", (array) $row->flags)) ? 63 : 0);
			return $row;
		}

		function seek($offset) {
			for ($i=0; $i < $offset; $i++) {
				$this->fetch();
			}
		}
	}
}

?>
<?php
/** Add or overwrite a driver */
function add_driver(string $id, string $name): void {
	SqlDriver::$drivers[$id] = $name;
}

/** Get driver name */
function get_driver(string $id): ?string {
	return SqlDriver::$drivers[$id];
}

abstract class SqlDriver {
	/** @var Driver */ static $instance;
	/** @var string[] */ static $drivers = array(); // all available drivers
	/** @var list<string> */ static $extensions = array(); // possible extensions in the current driver
	/** @var string */ static $jush; // JUSH identifier

	/** @var Db */ protected $conn;
	/** @var int[][] */ protected $types = array(); // [$group => [$type => $maximum_unsigned_length, ...], ...]
	/** @var string[] */ public $insertFunctions = array(); // ["$type|$type2" => "$function/$function2"] functions used in edit and insert
	/** @var string[] */ public $editFunctions = array(); // ["$type|$type2" => "$function/$function2"] functions used in edit only
	/** @var list<string> */ public $unsigned = array(); // number variants
	/** @var list<string> */ public $operators = array(); // operators used in select
	/** @var list<string> */ public $functions = array(); // functions used in select
	/** @var list<string> */ public $grouping = array(); // grouping functions used in select
	/** @var string */ public $onActions = "RESTRICT|NO ACTION|CASCADE|SET NULL|SET DEFAULT"; // used in foreign_keys()
	/** @var list<string> */ public $partitionBy = array(); // supported partitioning types
	/** @var string */ public $inout = "IN|OUT|INOUT"; // used in routines
	/** @var string */ public $enumLength = "'(?:''|[^'\\\\]|\\\\.)*'"; // regular expression for parsing enum lengths
	/** @var list<string> */ public $generated = array(); // allowed types of generated columns

	/** Connect to the database
	* @return Db|string string for error
	*/
	static function connect(string $server, string $username, string $password) {
		$connection = new Db;
		return ($connection->attach($server, $username, $password) ?: $connection);
	}

	/** Create object for performing database operations */
	function __construct(Db $connection) {
		$this->conn = $connection;
	}

	/** Get all types
	* @return int[] [$type => $maximum_unsigned_length, ...]
	*/
	function types(): array {
		return call_user_func_array('array_merge', array_values($this->types));
	}

	/** Get structured types
	* @return list<string>[]|list<string> [$description => [$type, ...], ...]
	*/
	function structuredTypes(): array {
		return array_map('array_keys', $this->types);
	}

	/** Get enum values
	* @param Field $field
	* @return string|void
	*/
	function enumLength(array $field) {
	}

	/** Function used to convert the value inputted by user
	* @param Field $field
	* @return string|void
	*/
	function unconvertFunction(array $field) {
	}

	/** Select data from table
	* @param list<string> $select result of adminer()->selectColumnsProcess()[0]
	* @param list<string> $where result of adminer()->selectSearchProcess()
	* @param list<string> $group result of adminer()->selectColumnsProcess()[1]
	* @param list<string> $order result of adminer()->selectOrderProcess()
	* @param int $limit result of adminer()->selectLimitProcess()
	* @param int $page index of page starting at zero
	* @param bool $print whether to print the query
	* @return Result|false
	*/
	function select(string $table, array $select, array $where, array $group, array $order = array(), int $limit = 1, ?int $page = 0, bool $print = false) {
		$is_group = (count($group) < count($select));
		$query = adminer()->selectQueryBuild($select, $where, $group, $order, $limit, $page);
		if (!$query) {
			$query = "SELECT" . limit(
				($_GET["page"] != "last" && $limit && $group && $is_group && JUSH == "sql" ? "SQL_CALC_FOUND_ROWS " : "") . implode(", ", $select) . "\nFROM " . table($table),
				($where ? "\nWHERE " . implode(" AND ", $where) : "") . ($group && $is_group ? "\nGROUP BY " . implode(", ", $group) : "") . ($order ? "\nORDER BY " . implode(", ", $order) : ""),
				$limit,
				($page ? $limit * $page : 0),
				"\n"
			);
		}
		$start = microtime(true);
		$return = $this->conn->query($query);
		if ($print) {
			echo adminer()->selectQuery($query, $start, !$return);
		}
		return $return;
	}

	/** Delete data from table
	* @param string $queryWhere " WHERE ..."
	* @param int $limit 0 or 1
	* @return Result|bool
	*/
	function delete(string $table, string $queryWhere, int $limit = 0) {
		$query = "FROM " . table($table);
		return queries("DELETE" . ($limit ? limit1($table, $query, $queryWhere) : " $query$queryWhere"));
	}

	/** Update data in table
	* @param string[] $set escaped columns in keys, quoted data in values
	* @param string $queryWhere " WHERE ..."
	* @param int $limit 0 or 1
	* @return Result|bool
	*/
	function update(string $table, array $set, string $queryWhere, int $limit = 0, string $separator = "\n") {
		$values = array();
		foreach ($set as $key => $val) {
			$values[] = "$key = $val";
		}
		$query = table($table) . " SET$separator" . implode(",$separator", $values);
		return queries("UPDATE" . ($limit ? limit1($table, $query, $queryWhere, $separator) : " $query$queryWhere"));
	}

	/** Insert data into table
	* @param string[] $set escaped columns in keys, quoted data in values
	* @return Result|bool
	*/
	function insert(string $table, array $set) {
		return queries("INSERT INTO " . table($table) . ($set
			? " (" . implode(", ", array_keys($set)) . ")\nVALUES (" . implode(", ", $set) . ")"
			: " DEFAULT VALUES"
		) . $this->insertReturning($table));
	}

	/** Get RETURNING clause for INSERT queries (PostgreSQL specific) */
	function insertReturning(string $table): string {
		return "";
	}

	/** Insert or update data in table
	* @param list<string[]> $rows of arrays with escaped columns in keys and quoted data in values
	* @param int[] $primary column names in keys
	* @return Result|bool
	*/
	function insertUpdate(string $table, array $rows, array $primary) {
		return false;
	}

	/** Begin transaction
	* @return Result|bool
	*/
	function begin() {
		return queries("BEGIN");
	}

	/** Commit transaction
	* @return Result|bool
	*/
	function commit() {
		return queries("COMMIT");
	}

	/** Rollback transaction
	* @return Result|bool
	*/
	function rollback() {
		return queries("ROLLBACK");
	}

	/** Return query with a timeout
	* @param int $timeout seconds
	* @return string|void null if the driver doesn't support query timeouts
	*/
	function slowQuery(string $query, int $timeout) {
	}

	/** Convert column to be searchable
	* @param string $idf escaped column name
	* @param array{op:string, val:string} $val
	* @param Field $field
	*/
	function convertSearch(string $idf, array $val, array $field): string {
		return $idf;
	}

	/** Convert value returned by database to actual value
	* @param Field $field
	*/
	function value(?string $val, array $field): ?string {
		return (method_exists($this->conn, 'value') ? $this->conn->value($val, $field) : $val);
	}

	/** Quote binary string */
	function quoteBinary(string $s): string {
		return q($s);
	}

	/** Get warnings about the last command
	* @return string|void HTML
	*/
	function warnings() {
	}

	/** Get help link for table
	* @return string|void relative URL
	*/
	function tableHelp(string $name, bool $is_view = false) {
	}

	/** Get tables this table inherits from
	* @return list<string>
	*/
	function inheritsFrom(string $table): array {
		return array();
	}

	/** Get inherited tables
	* @return list<string>
	*/
	function inheritedTables(string $table): array {
		return array();
	}

	/** Get partitions info
	* @return Partitions
	*/
	function partitionsInfo(string $table): array {
		return array();
	}

	/** Check if C-style escapes are supported */
	function hasCStyleEscapes(): bool {
		return false;
	}

	/** Get supported engines
	* @return list<string>
	*/
	function engines(): array {
		return array();
	}

	/** Check whether table supports indexes
	* @param TableStatus $table_status
	*/
	function supportsIndex(array $table_status): bool {
		return !is_view($table_status);
	}

	/** Return list of supported index algorithms, first one is default
	 * @param TableStatus $tableStatus
	 * @return list<string>
	 */
	function indexAlgorithms(array $tableStatus): array {
		return array();
	}

	/** Get defined check constraints
	* @return string[] [$name => $clause]
	*/
	function checkConstraints(string $table): array {
		// MariaDB contains CHECK_CONSTRAINTS.TABLE_NAME, MySQL and PostrgreSQL not
		return get_key_vals("SELECT c.CONSTRAINT_NAME, CHECK_CLAUSE
FROM INFORMATION_SCHEMA.CHECK_CONSTRAINTS c
JOIN INFORMATION_SCHEMA.TABLE_CONSTRAINTS t ON c.CONSTRAINT_SCHEMA = t.CONSTRAINT_SCHEMA AND c.CONSTRAINT_NAME = t.CONSTRAINT_NAME
WHERE c.CONSTRAINT_SCHEMA = " . q($_GET["ns"] != "" ? $_GET["ns"] : DB) . "
AND t.TABLE_NAME = " . q($table) . "
AND CHECK_CLAUSE NOT LIKE '% IS NOT NULL'", $this->conn); // ignore default IS NOT NULL checks in PostrgreSQL
	}

	/** Get all fields in the current schema
	* @return array<list<array{field:string, null:bool, type:string, length:?numeric-string}>> optionally also 'primary'
	*/
	function allFields(): array {
		$return = array();
		if (DB != "") {
			foreach (
				get_rows("SELECT TABLE_NAME AS tab, COLUMN_NAME AS field, IS_NULLABLE AS nullable, DATA_TYPE AS type, CHARACTER_MAXIMUM_LENGTH AS length" . (JUSH == 'sql' ? ", COLUMN_KEY = 'PRI' AS `primary`" : "") . "
FROM INFORMATION_SCHEMA.COLUMNS
WHERE TABLE_SCHEMA = " . q($_GET["ns"] != "" ? $_GET["ns"] : DB) . "
ORDER BY TABLE_NAME, ORDINAL_POSITION", $this->conn) as $row
			) {
				$row["null"] = ($row["nullable"] == "YES");
				$return[$row["tab"]][] = $row;
			}
		}
		return $return;
	}
}

?>
<?php
add_driver("sqlite", "SQLite");

if (isset($_GET["sqlite"])) {
	define('Adminer\DRIVER', "sqlite");

	if (class_exists("SQLite3") && $_GET["ext"] != "pdo") {
		abstract class SqliteDb extends SqlDb {
			public $extension = "SQLite3";
			private $link;

			function attach(string $filename, string $username, string $password): string {
				$this->link = new \SQLite3($filename);
				$version = $this->link->version();
				$this->server_info = $version["versionString"];
				return '';
			}

			function query(string $query, bool $unbuffered = false) {
				$result = @$this->link->query($query);
				$this->error = "";
				if (!$result) {
					$this->errno = $this->link->lastErrorCode();
					$this->error = $this->link->lastErrorMsg();
					return false;
				} elseif ($result->numColumns()) {
					return new Result($result);
				}
				$this->affected_rows = $this->link->changes();
				return true;
			}

			function quote(string $string): string {
				return (is_utf8($string)
					? "'" . $this->link->escapeString($string) . "'"
					: "x'" . first(unpack('H*', $string)) . "'"
				);
			}
		}

		class Result {
			public $num_rows;
			private $result, $offset = 0;

			function __construct($result) {
				$this->result = $result;
			}

			function fetch_assoc() {
				return $this->result->fetchArray(SQLITE3_ASSOC);
			}

			function fetch_row() {
				return $this->result->fetchArray(SQLITE3_NUM);
			}

			function fetch_field(): \stdClass {
				$column = $this->offset++;
				$type = $this->result->columnType($column);
				return (object) array(
					"name" => $this->result->columnName($column),
					"type" => ($type == SQLITE3_TEXT ? 15 : 0),
					"charsetnr" => ($type == SQLITE3_BLOB ? 63 : 0), // 63 - binary
				);
			}

			function __destruct() {
				$this->result->finalize();
			}
		}

	} elseif (extension_loaded("pdo_sqlite")) {
		abstract class SqliteDb extends PdoDb {
			public $extension = "PDO_SQLite";

			function attach(string $filename, string $username, string $password): string {
				return $this->dsn(DRIVER . ":$filename", "", "");
			}
		}

	}

	if (class_exists('Adminer\SqliteDb')) {
		class Db extends SqliteDb {
			function attach(string $filename, string $username, string $password): string {
				parent::attach($filename, $username, $password);
				$this->query("PRAGMA foreign_keys = 1");
				$this->query("PRAGMA busy_timeout = 500");
				return '';
			}

			function select_db(string $filename): bool {
				if (is_readable($filename) && $this->query("ATTACH " . $this->quote(preg_match("~(^[/\\\\]|:)~", $filename) ? $filename : dirname($_SERVER["SCRIPT_FILENAME"]) . "/$filename") . " AS a")) {
					return !self::attach($filename, '', '');
				}
				return false;
			}
		}
	}



	class Driver extends SqlDriver {
		static $extensions = array("SQLite3", "PDO_SQLite");
		static $jush = "sqlite";

		protected $types = array(array("integer" => 0, "real" => 0, "numeric" => 0, "text" => 0, "blob" => 0));

		public $insertFunctions = array(); // "text" => "date('now')/time('now')/datetime('now')",
		public $editFunctions = array(
			"integer|real|numeric" => "+/-",
			// "text" => "date/time/datetime",
			"text" => "||",
		);

		public $operators = array("=", "<", ">", "<=", ">=", "!=", "LIKE", "LIKE %%", "IN", "IS NULL", "NOT LIKE", "NOT IN", "IS NOT NULL", "SQL"); // REGEXP can be user defined function
		public $functions = array("hex", "length", "lower", "round", "unixepoch", "upper");
		public $grouping = array("avg", "count", "count distinct", "group_concat", "max", "min", "sum");

		static function connect(string $server, string $username, string $password) {
			if ($password != "") {
				return lang(22);
			}
			return parent::connect(":memory:", "", "");
		}

		function __construct(Db $connection) {
			parent::__construct($connection);
			if (min_version(3.31, 0, $connection)) {
				$this->generated = array("STORED", "VIRTUAL");
			}
		}

		function structuredTypes(): array {
			return array_keys($this->types[0]);
		}

		function insertUpdate(string $table, array $rows, array $primary) {
			$values = array();
			foreach ($rows as $set) {
				$values[] = "(" . implode(", ", $set) . ")";
			}
			return queries("REPLACE INTO " . table($table) . " (" . implode(", ", array_keys(reset($rows))) . ") VALUES\n" . implode(",\n", $values));
		}

		function tableHelp(string $name, bool $is_view = false) {
			if ($name == "sqlite_sequence") {
				return "fileformat2.html#seqtab";
			}
			if ($name == "sqlite_master") {
				return "fileformat2.html#$name";
			}
		}

		function checkConstraints(string $table): array {
			preg_match_all('~ CHECK *(\( *(((?>[^()]*[^() ])|(?1))*) *\))~', get_val("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = " . q($table), 0, $this->conn), $matches); //! could be inside a comment
			return array_combine($matches[2], $matches[2]);
		}

		function allFields(): array {
			$return = array();
			foreach (tables_list() as $table => $type) {
				foreach (fields($table) as $field) {
					$return[$table][] = $field;
				}
			}
			return $return;
		}
	}



	function idf_escape($idf) {
		return '"' . str_replace('"', '""', $idf) . '"';
	}

	function table($idf) {
		return idf_escape($idf);
	}

	function get_databases($flush) {
		return array();
	}

	function limit($query, $where, $limit, $offset = 0, $separator = " ") {
		return " $query$where" . ($limit ? $separator . "LIMIT $limit" . ($offset ? " OFFSET $offset" : "") : "");
	}

	function limit1($table, $query, $where, $separator = "\n") {
		return (preg_match('~^INTO~', $query) || get_val("SELECT sqlite_compileoption_used('ENABLE_UPDATE_DELETE_LIMIT')")
			? limit($query, $where, 1, 0, $separator)
			: " $query WHERE rowid = (SELECT rowid FROM " . table($table) . $where . $separator . "LIMIT 1)" //! use primary key in tables with WITHOUT rowid
		);
	}

	function db_collation($db, $collations) {
		return get_val("PRAGMA encoding"); // there is no database list so $db == DB
	}

	function logged_user() {
		return get_current_user(); // should return effective user
	}

	function tables_list() {
		return get_key_vals("SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view') ORDER BY (name = 'sqlite_sequence'), name");
	}

	function count_tables($databases) {
		return array();
	}

	function table_status($name = "") {
		$return = array();
		foreach (get_rows("SELECT name AS Name, type AS Engine, 'rowid' AS Oid, '' AS Auto_increment FROM sqlite_master WHERE type IN ('table', 'view') " . ($name != "" ? "AND name = " . q($name) : "ORDER BY name")) as $row) {
			$row["Rows"] = get_val("SELECT COUNT(*) FROM " . idf_escape($row["Name"]));
			$return[$row["Name"]] = $row;
		}
		foreach (get_rows("SELECT * FROM sqlite_sequence" . ($name != "" ? " WHERE name = " . q($name) : ""), null, "") as $row) {
			$return[$row["name"]]["Auto_increment"] = $row["seq"];
		}
		return $return;
	}

	function is_view($table_status) {
		return $table_status["Engine"] == "view";
	}

	function fk_support($table_status) {
		return !get_val("SELECT sqlite_compileoption_used('OMIT_FOREIGN_KEY')");
	}

	function fields($table) {
		$return = array();
		$primary = "";
		foreach (get_rows("PRAGMA table_" . (min_version(3.31) ? "x" : "") . "info(" . table($table) . ")") as $row) {
			$name = $row["name"];
			$type = strtolower($row["type"]);
			$default = $row["dflt_value"];
			$return[$name] = array(
				"field" => $name,
				"type" => (preg_match('~int~i', $type) ? "integer" : (preg_match('~char|clob|text~i', $type) ? "text" : (preg_match('~blob~i', $type) ? "blob" : (preg_match('~real|floa|doub~i', $type) ? "real" : "numeric")))),
				"full_type" => $type,
				"default" => (preg_match("~^'(.*)'$~", $default, $match) ? str_replace("''", "'", $match[1]) : ($default == "NULL" ? null : $default)),
				"null" => !$row["notnull"],
				"privileges" => array("select" => 1, "insert" => 1, "update" => 1, "where" => 1, "order" => 1),
				"primary" => $row["pk"],
			);
			if ($row["pk"]) {
				if ($primary != "") {
					$return[$primary]["auto_increment"] = false;
				} elseif (preg_match('~^integer$~i', $type)) {
					$return[$name]["auto_increment"] = true;
				}
				$primary = $name;
			}
		}
		$sql = get_val("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = " . q($table));
		$idf = '(("[^"]*+")+|[a-z0-9_]+)';
		preg_match_all('~' . $idf . '\s+text\s+COLLATE\s+(\'[^\']+\'|\S+)~i', $sql, $matches, PREG_SET_ORDER);
		foreach ($matches as $match) {
			$name = str_replace('""', '"', preg_replace('~^"|"$~', '', $match[1]));
			if ($return[$name]) {
				$return[$name]["collation"] = trim($match[3], "'");
			}
		}
		preg_match_all('~' . $idf . '\s.*GENERATED ALWAYS AS \((.+)\) (STORED|VIRTUAL)~i', $sql, $matches, PREG_SET_ORDER);
		foreach ($matches as $match) {
			$name = str_replace('""', '"', preg_replace('~^"|"$~', '', $match[1]));
			$return[$name]["default"] = $match[3];
			$return[$name]["generated"] = strtoupper($match[4]);
		}
		return $return;
	}

	function indexes($table, $connection2 = null) {
		$connection2 = connection($connection2);
		$return = array();
		$sql = get_val("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = " . q($table), 0, $connection2);
		if (preg_match('~\bPRIMARY\s+KEY\s*\((([^)"]+|"[^"]*"|`[^`]*`)++)~i', $sql, $match)) {
			$return[""] = array("type" => "PRIMARY", "columns" => array(), "lengths" => array(), "descs" => array());
			preg_match_all('~((("[^"]*+")+|(?:`[^`]*+`)+)|(\S+))(\s+(ASC|DESC))?(,\s*|$)~i', $match[1], $matches, PREG_SET_ORDER);
			foreach ($matches as $match) {
				$return[""]["columns"][] = idf_unescape($match[2]) . $match[4];
				$return[""]["descs"][] = (preg_match('~DESC~i', $match[5]) ? '1' : null);
			}
		}
		if (!$return) {
			foreach (fields($table) as $name => $field) {
				if ($field["primary"]) {
					$return[""] = array("type" => "PRIMARY", "columns" => array($name), "lengths" => array(), "descs" => array(null));
				}
			}
		}
		$sqls = get_key_vals("SELECT name, sql FROM sqlite_master WHERE type = 'index' AND tbl_name = " . q($table), $connection2);
		foreach (get_rows("PRAGMA index_list(" . table($table) . ")", $connection2) as $row) {
			$name = $row["name"];
			$index = array("type" => ($row["unique"] ? "UNIQUE" : "INDEX"));
			$index["lengths"] = array();
			$index["descs"] = array();
			foreach (get_rows("PRAGMA index_info(" . idf_escape($name) . ")", $connection2) as $row1) {
				$index["columns"][] = $row1["name"];
				$index["descs"][] = null;
			}
			if (preg_match('~^CREATE( UNIQUE)? INDEX ' . preg_quote(idf_escape($name) . ' ON ' . idf_escape($table), '~') . ' \((.*)\)$~i', $sqls[$name], $regs)) {
				preg_match_all('/("[^"]*+")+( DESC)?/', $regs[2], $matches);
				foreach ($matches[2] as $key => $val) {
					if ($val) {
						$index["descs"][$key] = '1';
					}
				}
			}
			if (!$return[""] || $index["type"] != "UNIQUE" || $index["columns"] != $return[""]["columns"] || $index["descs"] != $return[""]["descs"] || !preg_match("~^sqlite_~", $name)) {
				$return[$name] = $index;
			}
		}
		return $return;
	}

	function foreign_keys($table) {
		$return = array();
		foreach (get_rows("PRAGMA foreign_key_list(" . table($table) . ")") as $row) {
			$foreign_key = &$return[$row["id"]];
			if (!$foreign_key) {
				$foreign_key = $row;
			}
			$foreign_key["source"][] = $row["from"];
			$foreign_key["target"][] = $row["to"];
		}
		return $return;
	}

	function view($name) {
		return array("select" => preg_replace('~^(?:[^`"[]+|`[^`]*`|"[^"]*")* AS\s+~iU', '', get_val("SELECT sql FROM sqlite_master WHERE type = 'view' AND name = " . q($name)))); //! identifiers may be inside []
	}

	function collations() {
		return (isset($_GET["create"]) ? get_vals("PRAGMA collation_list", 1) : array());
	}

	function information_schema($db) {
		return false;
	}

	function error() {
		return h(connection()->error);
	}

	function check_sqlite_name($name) {
		// avoid creating PHP files on unsecured servers
		$extensions = "db|sdb|sqlite";
		if (!preg_match("~^[^\\0]*\\.($extensions)\$~", $name)) {
			connection()->error = lang(23, str_replace("|", ", ", $extensions));
			return false;
		}
		return true;
	}

	function create_database($db, $collation) {
		if (file_exists($db)) {
			connection()->error = lang(24);
			return false;
		}
		if (!check_sqlite_name($db)) {
			return false;
		}
		try {
			$link = new Db();
			$link->attach($db, '', '');
		} catch (\Exception $ex) {
			connection()->error = $ex->getMessage();
			return false;
		}
		$link->query('PRAGMA encoding = "UTF-8"');
		$link->query('CREATE TABLE adminer (i)'); // otherwise creates empty file
		$link->query('DROP TABLE adminer');
		return true;
	}

	function drop_databases($databases) {
		connection()->attach(":memory:", '', ''); // to unlock file, doesn't work in PDO on Windows
		foreach ($databases as $db) {
			if (!@unlink($db)) {
				connection()->error = lang(24);
				return false;
			}
		}
		return true;
	}

	function rename_database($name, $collation) {
		if (!check_sqlite_name($name)) {
			return false;
		}
		connection()->attach(":memory:", '', '');
		connection()->error = lang(24);
		return @rename(DB, $name);
	}

	function auto_increment() {
		return " PRIMARY KEY AUTOINCREMENT";
	}

	function alter_table($table, $name, $fields, $foreign, $comment, $engine, $collation, $auto_increment, $partitioning) {
		$use_all_fields = ($table == "" || $foreign);
		foreach ($fields as $field) {
			if ($field[0] != "" || !$field[1] || $field[2]) {
				$use_all_fields = true;
				break;
			}
		}
		$alter = array();
		$originals = array();
		foreach ($fields as $field) {
			if ($field[1]) {
				$alter[] = ($use_all_fields ? $field[1] : "ADD " . implode($field[1]));
				if ($field[0] != "") {
					$originals[$field[0]] = $field[1][0];
				}
			}
		}
		if (!$use_all_fields) {
			foreach ($alter as $val) {
				if (!queries("ALTER TABLE " . table($table) . " $val")) {
					return false;
				}
			}
			if ($table != $name && !queries("ALTER TABLE " . table($table) . " RENAME TO " . table($name))) {
				return false;
			}
		} elseif (!recreate_table($table, $name, $alter, $originals, $foreign, $auto_increment)) {
			return false;
		}
		if ($auto_increment) {
			queries("BEGIN");
			queries("UPDATE sqlite_sequence SET seq = $auto_increment WHERE name = " . q($name)); // ignores error
			if (!connection()->affected_rows) {
				queries("INSERT INTO sqlite_sequence (name, seq) VALUES (" . q($name) . ", $auto_increment)");
			}
			queries("COMMIT");
		}
		return true;
	}

	/** Recreate table
	* @param string $table original name
	* @param string $name new name
	* @param list<list<string>> $fields [process_field()], empty to preserve
	* @param string[] $originals [$original => idf_escape($new_column)], empty to preserve
	* @param string[] $foreign [format_foreign_key()], empty to preserve
	* @param numeric-string|'' $auto_increment set auto_increment to this value, "" to preserve
	* @param list<array{string, string, list<string>|'DROP'}> $indexes [[$type, $name, $columns]], empty to preserve
	* @param string $drop_check CHECK constraint to drop
	* @param string $add_check CHECK constraint to add
	*/
	function recreate_table(string $table, string $name, array $fields, array $originals, array $foreign, string $auto_increment = "", $indexes = array(), string $drop_check = "", string $add_check = ""): bool {
		if ($table != "") {
			if (!$fields) {
				foreach (fields($table) as $key => $field) {
					if ($indexes) {
						$field["auto_increment"] = 0;
					}
					$fields[] = process_field($field, $field);
					$originals[$key] = idf_escape($key);
				}
			}
			$primary_key = false;
			foreach ($fields as $field) {
				if ($field[6]) {
					$primary_key = true;
				}
			}
			$drop_indexes = array();
			foreach ($indexes as $key => $val) {
				if ($val[2] == "DROP") {
					$drop_indexes[$val[1]] = true;
					unset($indexes[$key]);
				}
			}
			foreach (indexes($table) as $key_name => $index) {
				$columns = array();
				foreach ($index["columns"] as $key => $column) {
					if (!$originals[$column]) {
						continue 2;
					}
					$columns[] = $originals[$column] . ($index["descs"][$key] ? " DESC" : "");
				}
				if (!$drop_indexes[$key_name]) {
					if ($index["type"] != "PRIMARY" || !$primary_key) {
						$indexes[] = array($index["type"], $key_name, $columns);
					}
				}
			}
			foreach ($indexes as $key => $val) {
				if ($val[0] == "PRIMARY") {
					unset($indexes[$key]);
					$foreign[] = "  PRIMARY KEY (" . implode(", ", $val[2]) . ")";
				}
			}
			foreach (foreign_keys($table) as $key_name => $foreign_key) {
				foreach ($foreign_key["source"] as $key => $column) {
					if (!$originals[$column]) {
						continue 2;
					}
					$foreign_key["source"][$key] = idf_unescape($originals[$column]);
				}
				if (!isset($foreign[" $key_name"])) {
					$foreign[] = " " . format_foreign_key($foreign_key);
				}
			}
			queries("BEGIN");
		}
		$changes = array();
		foreach ($fields as $field) {
			if (preg_match('~GENERATED~', $field[3])) {
				unset($originals[array_search($field[0], $originals)]);
			}
			$changes[] = "  " . implode($field);
		}
		$changes = array_merge($changes, array_filter($foreign));
		foreach (driver()->checkConstraints($table) as $check) {
			if ($check != $drop_check) {
				$changes[] = "  CHECK ($check)";
			}
		}
		if ($add_check) {
			$changes[] = "  CHECK ($add_check)";
		}
		$temp_name = ($table == $name ? "adminer_$name" : $name);
		if (!queries("CREATE TABLE " . table($temp_name) . " (\n" . implode(",\n", $changes) . "\n)")) {
			// implicit ROLLBACK to not overwrite connection()->error
			return false;
		}
		if ($table != "") {
			if ($originals && !queries("INSERT INTO " . table($temp_name) . " (" . implode(", ", $originals) . ") SELECT " . implode(", ", array_map('Adminer\idf_escape', array_keys($originals))) . " FROM " . table($table))) {
				return false;
			}
			$triggers = array();
			foreach (triggers($table) as $trigger_name => $timing_event) {
				$trigger = trigger($trigger_name, $table);
				$triggers[] = "CREATE TRIGGER " . idf_escape($trigger_name) . " " . implode(" ", $timing_event) . " ON " . table($name) . "\n$trigger[Statement]";
			}
			$auto_increment = $auto_increment ? "" : get_val("SELECT seq FROM sqlite_sequence WHERE name = " . q($table)); // if $auto_increment is set then it will be updated later
			if (
				!queries("DROP TABLE " . table($table)) // drop before creating indexes and triggers to allow using old names
				|| ($table == $name && !queries("ALTER TABLE " . table($temp_name) . " RENAME TO " . table($name)))
				|| !alter_indexes($name, $indexes)
			) {
				return false;
			}
			if ($auto_increment) {
				queries("UPDATE sqlite_sequence SET seq = $auto_increment WHERE name = " . q($name)); // ignores error
			}
			foreach ($triggers as $trigger) {
				if (!queries($trigger)) {
					return false;
				}
			}
			queries("COMMIT");
		}
		return true;
	}

	function index_sql($table, $type, $name, $columns) {
		return "CREATE $type " . ($type != "INDEX" ? "INDEX " : "")
			. idf_escape($name != "" ? $name : uniqid($table . "_"))
			. " ON " . table($table)
			. " $columns"
		;
	}

	function alter_indexes($table, $alter) {
		foreach ($alter as $primary) {
			if ($primary[0] == "PRIMARY") {
				return recreate_table($table, $table, array(), array(), array(), "", $alter);
			}
		}
		foreach (array_reverse($alter) as $val) {
			if (
				!queries($val[2] == "DROP"
				? "DROP INDEX " . idf_escape($val[1])
				: index_sql($table, $val[0], $val[1], "(" . implode(", ", $val[2]) . ")"))
			) {
				return false;
			}
		}
		return true;
	}

	function truncate_tables($tables) {
		return apply_queries("DELETE FROM", $tables);
	}

	function drop_views($views) {
		return apply_queries("DROP VIEW", $views);
	}

	function drop_tables($tables) {
		return apply_queries("DROP TABLE", $tables);
	}

	function move_tables($tables, $views, $target) {
		return false;
	}

	function trigger($name, $table) {
		if ($name == "") {
			return array("Statement" => "BEGIN\n\t;\nEND");
		}
		$idf = '(?:[^`"\s]+|`[^`]*`|"[^"]*")+';
		$trigger_options = trigger_options();
		preg_match(
			"~^CREATE\\s+TRIGGER\\s*$idf\\s*(" . implode("|", $trigger_options["Timing"]) . ")\\s+([a-z]+)(?:\\s+OF\\s+($idf))?\\s+ON\\s*$idf\\s*(?:FOR\\s+EACH\\s+ROW\\s)?(.*)~is",
			get_val("SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = " . q($name)),
			$match
		);
		$of = $match[3];
		return array(
			"Timing" => strtoupper($match[1]),
			"Event" => strtoupper($match[2]) . ($of ? " OF" : ""),
			"Of" => idf_unescape($of),
			"Trigger" => $name,
			"Statement" => $match[4],
		);
	}

	function triggers($table) {
		$return = array();
		$trigger_options = trigger_options();
		foreach (get_rows("SELECT * FROM sqlite_master WHERE type = 'trigger' AND tbl_name = " . q($table)) as $row) {
			preg_match('~^CREATE\s+TRIGGER\s*(?:[^`"\s]+|`[^`]*`|"[^"]*")+\s*(' . implode("|", $trigger_options["Timing"]) . ')\s*(.*?)\s+ON\b~i', $row["sql"], $match);
			$return[$row["name"]] = array($match[1], $match[2]);
		}
		return $return;
	}

	function trigger_options() {
		return array(
			"Timing" => array("BEFORE", "AFTER", "INSTEAD OF"),
			"Event" => array("INSERT", "UPDATE", "UPDATE OF", "DELETE"),
			"Type" => array("FOR EACH ROW"),
		);
	}

	function begin() {
		return queries("BEGIN");
	}

	function last_id($result) {
		return get_val("SELECT LAST_INSERT_ROWID()");
	}

	function explain($connection, $query) {
		return $connection->query("EXPLAIN QUERY PLAN $query");
	}

	function found_rows($table_status, $where) {
	}

	function types(): array {
		return array();
	}

	function create_sql($table, $auto_increment, $style) {
		$return = get_val("SELECT sql FROM sqlite_master WHERE type IN ('table', 'view') AND name = " . q($table));
		foreach (indexes($table) as $name => $index) {
			if ($name == '') {
				continue;
			}
			$return .= ";\n\n" . index_sql($table, $index['type'], $name, "(" . implode(", ", array_map('Adminer\idf_escape', $index['columns'])) . ")");
		}
		return $return;
	}

	function truncate_sql($table) {
		return "DELETE FROM " . table($table);
	}

	function use_sql($database, $style = "") {
	}

	function trigger_sql($table) {
		return implode(get_vals("SELECT sql || ';;\n' FROM sqlite_master WHERE type = 'trigger' AND tbl_name = " . q($table)));
	}

	function show_variables() {
		$return = array();
		foreach (get_rows("PRAGMA pragma_list") as $row) {
			$name = $row["name"];
			if ($name != "pragma_list" && $name != "compile_options") {
				$return[$name] = array($name, '');
				foreach (get_rows("PRAGMA $name") as $row) {
					$return[$name][1] .= implode(", ", $row) . "\n";
				}
			}
		}
		return $return;
	}

	function show_status() {
		$return = array();
		foreach (get_vals("PRAGMA compile_options") as $option) {
			$return[] = explode("=", $option, 2) + array('', '');
		}
		return $return;
	}

	function convert_field($field) {
	}

	function unconvert_field($field, $return) {
		return $return;
	}

	function support($feature) {
		return preg_match('~^(check|columns|database|drop_col|dump|indexes|descidx|move_col|sql|status|table|trigger|variables|view|view_trigger)$~', $feature);
	}
}

?>
<?php
add_driver("pgsql", "PostgreSQL");

if (isset($_GET["pgsql"])) {
	define('Adminer\DRIVER', "pgsql");

	if (extension_loaded("pgsql") && $_GET["ext"] != "pdo") {
		class PgsqlDb extends SqlDb {
			public $extension = "PgSQL";
			public $timeout = 0;
			private $link, $string, $database = true;

			function _error($errno, $error) {
				if (ini_bool("html_errors")) {
					$error = html_entity_decode(strip_tags($error));
				}
				$error = preg_replace('~^[^:]*: ~', '', $error);
				$this->error = $error;
			}

			function attach(string $server, string $username, string $password): string {
				$db = adminer()->database();
				set_error_handler(array($this, '_error'));
				list($host, $port) = host_port(addcslashes($server, "'\\"));
				$this->string = "host='$host'" . ($port ? " port='$port'" : "") . " user='" . addcslashes($username, "'\\") . "' password='" . addcslashes($password, "'\\") . "'";
				$ssl = adminer()->connectSsl();
				if (isset($ssl["mode"])) {
					$this->string .= " sslmode='" . $ssl["mode"] . "'";
				}
				$this->link = @pg_connect("$this->string dbname='" . ($db != "" ? addcslashes($db, "'\\") : "postgres") . "'", PGSQL_CONNECT_FORCE_NEW);
				if (!$this->link && $db != "") {
					// try to connect directly with database for performance
					$this->database = false;
					$this->link = @pg_connect("$this->string dbname='postgres'", PGSQL_CONNECT_FORCE_NEW);
				}
				restore_error_handler();
				if ($this->link) {
					pg_set_client_encoding($this->link, "UTF8");
				}
				return ($this->link ? '' : $this->error);
			}

			function quote(string $string): string {
				return (function_exists('pg_escape_literal')
					? pg_escape_literal($this->link, $string) // available since PHP 5.4.4
					: "'" . pg_escape_string($this->link, $string) . "'"
				);
			}

			function value(?string $val, array $field): ?string {
				return ($field["type"] == "bytea" && $val !== null ? pg_unescape_bytea($val) : $val);
			}

			function select_db(string $database) {
				if ($database == adminer()->database()) {
					return $this->database;
				}
				$return = @pg_connect("$this->string dbname='" . addcslashes($database, "'\\") . "'", PGSQL_CONNECT_FORCE_NEW);
				if ($return) {
					$this->link = $return;
				}
				return $return;
			}

			function close() {
				$this->link = @pg_connect("$this->string dbname='postgres'");
			}

			function query(string $query, bool $unbuffered = false) {
				$result = @pg_query($this->link, $query);
				$this->error = "";
				if (!$result) {
					$this->error = pg_last_error($this->link);
					$return = false;
				} elseif (!pg_num_fields($result)) {
					$this->affected_rows = pg_affected_rows($result);
					$return = true;
				} else {
					$return = new Result($result);
				}
				if ($this->timeout) {
					$this->timeout = 0;
					$this->query("RESET statement_timeout");
				}
				return $return;
			}

			function warnings() {
				return h(pg_last_notice($this->link)); // second parameter is available since PHP 7.1.0
			}

			/** Copy from array into a table
			* @param list<string> $rows
			*/
			function copyFrom(string $table, array $rows): bool {
				$this->error = '';
				set_error_handler(function (int $errno, string $error): bool {
					$this->error = (ini_bool('html_errors') ? html_entity_decode($error) : $error);
					return true;
				});
				$return = pg_copy_from($this->link, $table, $rows);
				restore_error_handler();
				return $return;
			}
		}

		class Result {
			public $num_rows;
			private $result, $offset = 0;

			function __construct($result) {
				$this->result = $result;
				$this->num_rows = pg_num_rows($result);
			}

			function fetch_assoc() {
				return pg_fetch_assoc($this->result);
			}

			function fetch_row() {
				return pg_fetch_row($this->result);
			}

			function fetch_field(): \stdClass {
				$column = $this->offset++;
				$return = new \stdClass;
				$return->orgtable = pg_field_table($this->result, $column);
				$return->name = pg_field_name($this->result, $column);
				$type = pg_field_type($this->result, $column);
				$return->type = (preg_match(number_type(), $type) ? 0 : 15);
				$return->charsetnr = ($type == "bytea" ? 63 : 0); // 63 - binary
				return $return;
			}

			function __destruct() {
				pg_free_result($this->result);
			}
		}

	} elseif (extension_loaded("pdo_pgsql")) {
		class PgsqlDb extends PdoDb {
			public $extension = "PDO_PgSQL";
			public $timeout = 0;

			function attach(string $server, string $username, string $password): string {
				$db = adminer()->database();
				list($host, $port) = host_port(addcslashes($server, "'\\"));
				//! client_encoding is supported since 9.1, but we can't yet use min_version here
				$dsn = "pgsql:host='$host'" . ($port ? " port='$port'" : "") . " client_encoding=utf8 dbname='" . ($db != "" ? addcslashes($db, "'\\") : "postgres") . "'";
				$ssl = adminer()->connectSsl();
				if (isset($ssl["mode"])) {
					$dsn .= " sslmode='" . $ssl["mode"] . "'";
				}
				return $this->dsn($dsn, $username, $password);
			}

			function select_db(string $database) {
				return (adminer()->database() == $database);
			}

			function query(string $query, bool $unbuffered = false) {
				$return = parent::query($query, $unbuffered);
				if ($this->timeout) {
					$this->timeout = 0;
					parent::query("RESET statement_timeout");
				}
				return $return;
			}

			function warnings() {
				// not implemented in PDO_PgSQL as of PHP 7.2.1
			}

			function copyFrom(string $table, array $rows): bool {
				$return = $this->pdo->pgsqlCopyFromArray($table, $rows);
				$this->error = idx($this->pdo->errorInfo(), 2) ?: '';
				return $return;
			}

			function close() {
			}
		}

	}



	if (class_exists('Adminer\PgsqlDb')) {
		class Db extends PgsqlDb {
			function multi_query(string $query) {
				if (preg_match('~\bCOPY\s+(.+?)\s+FROM\s+stdin;\n?(.*)\n\\\\\.$~is', str_replace("\r\n", "\n", $query), $match)) { // no ^ to allow leading comments
					$rows = explode("\n", $match[2]);
					$this->affected_rows = count($rows);
					return $this->copyFrom($match[1], $rows);
				}
				return parent::multi_query($query);
			}
		}
	}



	class Driver extends SqlDriver {
		static $extensions = array("PgSQL", "PDO_PgSQL");
		static $jush = "pgsql";

		public $operators = array("=", "<", ">", "<=", ">=", "!=", "~", "!~", "LIKE", "LIKE %%", "ILIKE", "ILIKE %%", "IN", "IS NULL", "NOT LIKE", "NOT ILIKE", "NOT IN", "IS NOT NULL", "SQL"); //! SQL - same-site CSRF
		public $functions = array("char_length", "lower", "round", "to_hex", "to_timestamp", "upper");
		public $grouping = array("avg", "count", "count distinct", "max", "min", "sum");

		public string $nsOid = "(SELECT oid FROM pg_namespace WHERE nspname = current_schema())";

		static function connect(string $server, string $username, string $password) {
			$connection = parent::connect($server, $username, $password);
			if (is_string($connection)) {
				return $connection;
			}
			$version = get_val("SELECT version()", 0, $connection);
			$connection->flavor = (preg_match('~CockroachDB~', $version) ? 'cockroach' : '');
			$connection->server_info = preg_replace('~^\D*([\d.]+[-\w]*).*~', '\1', $version);
			if (min_version(9, 0, $connection)) {
				$connection->query("SET application_name = 'Adminer'");
			}
			if ($connection->flavor == 'cockroach') { // we don't use "PostgreSQL / CockroachDB" by default because it's too long
				add_driver(DRIVER, "CockroachDB");
			}
			return $connection;
		}

		function __construct(Db $connection) {
			parent::__construct($connection);
			$this->types = array( //! arrays
				lang(25) => array("smallint" => 5, "integer" => 10, "bigint" => 19, "boolean" => 1, "numeric" => 0, "real" => 7, "double precision" => 16, "money" => 20),
				lang(26) => array("date" => 13, "time" => 17, "timestamp" => 20, "timestamptz" => 21, "interval" => 0),
				lang(27) => array("character" => 0, "character varying" => 0, "text" => 0, "tsquery" => 0, "tsvector" => 0, "uuid" => 0, "xml" => 0),
				lang(28) => array("bit" => 0, "bit varying" => 0, "bytea" => 0),
				lang(29) => array("cidr" => 43, "inet" => 43, "macaddr" => 17, "macaddr8" => 23, "txid_snapshot" => 0),
				lang(30) => array("box" => 0, "circle" => 0, "line" => 0, "lseg" => 0, "path" => 0, "point" => 0, "polygon" => 0),
			);
			if (min_version(9.2, 0, $connection)) {
				$this->types[lang(27)]["json"] = 4294967295;
				if (min_version(9.4, 0, $connection)) {
					$this->types[lang(27)]["jsonb"] = 4294967295;
				}
			}
			$this->insertFunctions = array(
				"char" => "md5",
				"date|time" => "now",
			);
			$this->editFunctions = array(
				number_type() => "+/-",
				"date|time" => "+ interval/- interval", //! escape
				"char|text" => "||",
			);
			if (min_version(12, 0, $connection)) {
				$this->generated = array("STORED");
			}
			$this->partitionBy = array("RANGE", "LIST");
			if (!$connection->flavor) {
				$this->partitionBy[] = "HASH";
			}
		}

		function enumLength(array $field) {
			$enum = $this->types[lang(6)][$field["type"]];
			return ($enum ? type_values($enum) : "");
		}

		function setUserTypes($types) {
			$this->types[lang(6)] = array_flip($types);
		}

		function insertReturning(string $table): string {
			$auto_increment = array_filter(fields($table), function ($field) {
				return $field['auto_increment'];
			});
			return (count($auto_increment) == 1 ? " RETURNING " . idf_escape(key($auto_increment)) : "");
		}

		function insertUpdate(string $table, array $rows, array $primary) {
			foreach ($rows as $set) {
				$update = array();
				$where = array();
				foreach ($set as $key => $val) {
					$update[] = "$key = $val";
					if (isset($primary[idf_unescape($key)])) {
						$where[] = "$key = $val";
					}
				}
				if (
					!(($where && queries("UPDATE " . table($table) . " SET " . implode(", ", $update) . " WHERE " . implode(" AND ", $where)) && $this->conn->affected_rows)
					|| queries("INSERT INTO " . table($table) . " (" . implode(", ", array_keys($set)) . ") VALUES (" . implode(", ", $set) . ")"))
				) {
					return false;
				}
			}
			return true;
		}

		function slowQuery(string $query, int $timeout) {
			$this->conn->query("SET statement_timeout = " . (1000 * $timeout));
			$this->conn->timeout = 1000 * $timeout;
			return $query;
		}

		function convertSearch(string $idf, array $val, array $field): string {
			$textTypes = "char|text";
			if (strpos($val["op"], "LIKE") === false) {
				$textTypes .= "|date|time(stamp)?|boolean|uuid|inet|cidr|macaddr|" . number_type();
			}

			return (preg_match("~$textTypes~", $field["type"]) ? $idf : "CAST($idf AS text)");
		}

		function quoteBinary(string $s): string {
			return "'\\x" . bin2hex($s) . "'"; // available since PostgreSQL 8.1
		}

		function warnings() {
			return $this->conn->warnings();
		}

		function tableHelp(string $name, bool $is_view = false) {
			$links = array(
				"information_schema" => "infoschema",
				"pg_catalog" => ($is_view ? "view" : "catalog"),
			);
			$link = $links[$_GET["ns"]];
			if ($link) {
				return "$link-" . str_replace("_", "-", $name) . ".html";
			}
		}

		function inheritsFrom(string $table): array {
			return get_vals("SELECT relname FROM pg_class JOIN pg_inherits ON inhparent = oid WHERE inhrelid = " . $this->tableOid($table) . " ORDER BY 1");
		}

		function inheritedTables(string $table): array {
			return get_vals("SELECT relname FROM pg_inherits JOIN pg_class ON inhrelid = oid WHERE inhparent = " . $this->tableOid($table) . " ORDER BY 1");
		}

		function partitionsInfo(string $table): array {
			$row = (min_version(10) ? $this->conn->query("SELECT * FROM pg_partitioned_table WHERE partrelid = " . $this->tableOid($table))->fetch_assoc() : null);
			if ($row) {
				$attrs = get_vals("SELECT attname FROM pg_attribute WHERE attrelid = $row[partrelid] AND attnum IN (" . str_replace(" ", ", ", $row["partattrs"]) . ")"); //! ordering
				$by = array('h' => 'HASH', 'l' => 'LIST', 'r' => 'RANGE');
				return array(
					"partition_by" => $by[$row["partstrat"]],
					"partition" => implode(", ", array_map('Adminer\idf_escape', $attrs)),
				);
			}
			return array();
		}

		function tableOid(string $table): string {
			return "(SELECT oid FROM pg_class WHERE relnamespace = $this->nsOid AND relname = " . q($table) . " AND relkind IN ('r', 'm', 'v', 'f', 'p'))";
		}

		function indexAlgorithms(array $tableStatus): array {
			static $return = array();
			if (!$return) {
				$return = get_vals("SELECT amname FROM pg_am" . (min_version(9.6) ? " WHERE amtype = 'i'" : "") . " ORDER BY amname = '" . ($this->conn->flavor == 'cockroach' ? "prefix" : "btree") . "' DESC, amname");
			}
			return $return;
		}

		function supportsIndex(array $table_status): bool {
			// returns true for "materialized view"
			return $table_status["Engine"] != "view";
		}

		function hasCStyleEscapes(): bool {
			static $c_style;
			if ($c_style === null) {
				$c_style = (get_val("SHOW standard_conforming_strings", 0, $this->conn) == "off");
			}
			return $c_style;
		}
	}



	function idf_escape($idf) {
		return '"' . str_replace('"', '""', $idf) . '"';
	}

	function table($idf) {
		return idf_escape($idf);
	}

	function get_databases($flush) {
		return get_vals("SELECT datname FROM pg_database
WHERE datallowconn = TRUE AND has_database_privilege(datname, 'CONNECT')
ORDER BY datname");
	}

	function limit($query, $where, $limit, $offset = 0, $separator = " ") {
		return " $query$where" . ($limit ? $separator . "LIMIT $limit" . ($offset ? " OFFSET $offset" : "") : "");
	}

	function limit1($table, $query, $where, $separator = "\n") {
		return (preg_match('~^INTO~', $query)
			? limit($query, $where, 1, 0, $separator)
			: " $query" . (is_view(table_status1($table)) ? $where : $separator . "WHERE ctid = (SELECT ctid FROM " . table($table) . $where . $separator . "LIMIT 1)")
		);
	}

	function db_collation($db, $collations) {
		return get_val("SELECT datcollate FROM pg_database WHERE datname = " . q($db));
	}

	function logged_user() {
		return get_val("SELECT user");
	}

	function tables_list() {
		$query = "SELECT table_name, table_type FROM information_schema.tables WHERE table_schema = current_schema()";
		if (support("materializedview")) {
			$query .= "
UNION ALL
SELECT matviewname, 'MATERIALIZED VIEW'
FROM pg_matviews
WHERE schemaname = current_schema()";
		}
		$query .= "
ORDER BY 1";
		return get_key_vals($query);
	}

	function count_tables($databases) {
		$return = array();
		foreach ($databases as $db) {
			if (connection()->select_db($db)) {
				$return[$db] = count(tables_list());
			}
		}
		return $return;
	}

	function table_status($name = "") {
		static $has_size;
		if ($has_size === null) {
			// https://github.com/cockroachdb/cockroach/issues/40391
			$has_size = get_val("SELECT 'pg_table_size'::regproc");
		}
		$return = array();
		foreach (
			get_rows("SELECT
	relname AS \"Name\",
	CASE relkind WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized view' ELSE 'table' END AS \"Engine\"" . ($has_size ? ",
	pg_table_size(c.oid) AS \"Data_length\",
	pg_indexes_size(c.oid) AS \"Index_length\"" : "") . ",
	obj_description(c.oid, 'pg_class') AS \"Comment\",
	" . (min_version(12) ? "''" : "CASE WHEN relhasoids THEN 'oid' ELSE '' END") . " AS \"Oid\",
	reltuples AS \"Rows\",
	" . (min_version(10) ? "relispartition::int AS partition," : "") . "
	current_schema() AS nspname
FROM pg_class c
WHERE relkind IN ('r', 'm', 'v', 'f', 'p')
AND relnamespace = " . driver()->nsOid . "
" . ($name != "" ? "AND relname = " . q($name) : "ORDER BY relname")) as $row //! Auto_increment
		) {
			$return[$row["Name"]] = $row;
		}
		return $return;
	}

	function is_view($table_status) {
		return in_array($table_status["Engine"], array("view", "materialized view"));
	}

	function fk_support($table_status) {
		return true;
	}

	function fields($table) {
		$return = array();
		$aliases = array(
			'timestamp without time zone' => 'timestamp',
			'timestamp with time zone' => 'timestamptz',
		);
		foreach (
			get_rows("SELECT
	a.attname AS field,
	format_type(a.atttypid, a.atttypmod) AS full_type,
	pg_get_expr(d.adbin, d.adrelid) AS default,
	a.attnotnull::int,
	col_description(a.attrelid, a.attnum) AS comment" . (min_version(10) ? ",
	a.attidentity" . (min_version(12) ? ",
	a.attgenerated" : "") : "") . "
FROM pg_attribute a
LEFT JOIN pg_attrdef d ON a.attrelid = d.adrelid AND a.attnum = d.adnum
WHERE a.attrelid = " . driver()->tableOid($table) . "
AND NOT a.attisdropped
AND a.attnum > 0
ORDER BY a.attnum") as $row
		) {
			//! collation, primary
			preg_match('~([^([]+)(\((.*)\))?([a-z ]+)?((\[[0-9]*])*)$~', $row["full_type"], $match);
			list(, $type, $length, $row["length"], $addon, $array) = $match;
			$row["length"] .= $array;
			$check_type = $type . $addon;
			if (isset($aliases[$check_type])) {
				$row["type"] = $aliases[$check_type];
				$row["full_type"] = $row["type"] . $length . $array;
			} else {
				$row["type"] = $type;
				$row["full_type"] = $row["type"] . $length . $addon . $array;
			}
			if (in_array($row['attidentity'], array('a', 'd'))) {
				$row['default'] = 'GENERATED ' . ($row['attidentity'] == 'd' ? 'BY DEFAULT' : 'ALWAYS') . ' AS IDENTITY';
			}
			$row["generated"] = ($row["attgenerated"] == "s" ? "STORED" : "");
			$row["null"] = !$row["attnotnull"];
			$row["auto_increment"] = $row['attidentity'] || preg_match('~^nextval\(~i', $row["default"])
				|| preg_match('~^unique_rowid\(~', $row["default"]); // CockroachDB
			$row["privileges"] = array("insert" => 1, "select" => 1, "update" => 1, "where" => 1, "order" => 1);
			if (preg_match('~(.+)::[^,)]+(.*)~', $row["default"], $match)) {
				$row["default"] = ($match[1] == "NULL" ? null : idf_unescape($match[1]) . $match[2]);
			}
			$return[$row["field"]] = $row;
		}
		return $return;
	}

	function indexes($table, $connection2 = null) {
		$connection2 = connection($connection2);
		$return = array();
		$table_oid = driver()->tableOid($table);
		$columns = get_key_vals("SELECT attnum, attname FROM pg_attribute WHERE attrelid = $table_oid AND attnum > 0", $connection2);
		foreach (
			get_rows("SELECT relname, indisunique::int, indisprimary::int, indkey, indoption, amname, pg_get_expr(indpred, indrelid, true) AS partial, pg_get_expr(indexprs, indrelid) AS indexpr
FROM pg_index
JOIN pg_class ON indexrelid = oid
JOIN pg_am ON pg_am.oid = pg_class.relam
WHERE indrelid = $table_oid
ORDER BY indisprimary DESC, indisunique DESC", $connection2) as $row
		) {
			$relname = $row["relname"];
			$return[$relname]["type"] = ($row["partial"] ? "INDEX" : ($row["indisprimary"] ? "PRIMARY" : ($row["indisunique"] ? "UNIQUE" : "INDEX")));
			$return[$relname]["columns"] = array();
			$return[$relname]["descs"] = array();
			$return[$relname]["algorithm"] = $row["amname"];
			$return[$relname]["partial"] = $row["partial"];
			$indexpr = preg_split('~(?<=\)), (?=\()~', $row["indexpr"]); //! '), (' used in expression
			foreach (explode(" ", $row["indkey"]) as $indkey) {
				$return[$relname]["columns"][] = ($indkey ? $columns[$indkey] : array_shift($indexpr));
			}
			foreach (explode(" ", $row["indoption"]) as $indoption) {
				$return[$relname]["descs"][] = (intval($indoption) & 1 ? '1' : null); // 1 - INDOPTION_DESC
			}
			$return[$relname]["lengths"] = array();
		}
		return $return;
	}

	function foreign_keys($table) {
		$return = array();
		foreach (
			get_rows("SELECT conname, condeferrable::int AS deferrable, pg_get_constraintdef(oid) AS definition
FROM pg_constraint
WHERE conrelid = " . driver()->tableOid($table) . "
AND contype = 'f'::char
ORDER BY conkey, conname") as $row
		) {
			if (preg_match('~FOREIGN KEY\s*\((.+)\)\s*REFERENCES (.+)\((.+)\)(.*)$~iA', $row['definition'], $match)) {
				$row['source'] = array_map('Adminer\idf_unescape', array_map('trim', explode(',', $match[1])));
				if (preg_match('~^(("([^"]|"")+"|[^"]+)\.)?"?("([^"]|"")+"|[^"]+)$~', $match[2], $match2)) {
					$row['ns'] = idf_unescape($match2[2]);
					$row['table'] = idf_unescape($match2[4]);
				}
				$row['target'] = array_map('Adminer\idf_unescape', array_map('trim', explode(',', $match[3])));
				$row['on_delete'] = (preg_match("~ON DELETE (" . driver()->onActions . ")~", $match[4], $match2) ? $match2[1] : 'NO ACTION');
				$row['on_update'] = (preg_match("~ON UPDATE (" . driver()->onActions . ")~", $match[4], $match2) ? $match2[1] : 'NO ACTION');
				$return[$row['conname']] = $row;
			}
		}
		return $return;
	}

	function view($name) {
		return array("select" => trim(get_val("SELECT pg_get_viewdef(" . driver()->tableOid($name) . ")")));
	}

	function collations() {
		//! supported in CREATE DATABASE
		return array();
	}

	function information_schema($db) {
		return get_schema() == "information_schema";
	}

	function error() {
		$return = h(connection()->error);
		if (preg_match('~^(.*\n)?([^\n]*)\n( *)\^(\n.*)?$~s', $return, $match)) {
			$return = $match[1] . preg_replace('~((?:[^&]|&[^;]*;){' . strlen($match[3]) . '})(.*)~', '\1<b>\2</b>', $match[2]) . $match[4];
		}
		return nl_br($return);
	}

	function create_database($db, $collation) {
		return queries("CREATE DATABASE " . idf_escape($db) . ($collation ? " ENCODING " . idf_escape($collation) : ""));
	}

	function drop_databases($databases) {
		connection()->close();
		return apply_queries("DROP DATABASE", $databases, 'Adminer\idf_escape');
	}

	function rename_database($name, $collation) {
		connection()->close();
		return queries("ALTER DATABASE " . idf_escape(DB) . " RENAME TO " . idf_escape($name));
	}

	function auto_increment() {
		return "";
	}

	function alter_table($table, $name, $fields, $foreign, $comment, $engine, $collation, $auto_increment, $partitioning) {
		$alter = array();
		$queries = array();
		if ($table != "" && $table != $name) {
			$queries[] = "ALTER TABLE " . table($table) . " RENAME TO " . table($name);
		}
		$sequence = "";
		foreach ($fields as $field) {
			$column = idf_escape($field[0]);
			$val = $field[1];
			if (!$val) {
				$alter[] = "DROP $column";
			} else {
				$val5 = $val[5];
				unset($val[5]);
				if ($field[0] == "") {
					if (isset($val[6])) { // auto_increment
						$val[1] = ($val[1] == " bigint" ? " big" : ($val[1] == " smallint" ? " small" : " ")) . "serial";
					}
					$alter[] = ($table != "" ? "ADD " : "  ") . implode($val);
					if (isset($val[6])) {
						$alter[] = ($table != "" ? "ADD" : " ") . " PRIMARY KEY ($val[0])";
					}
				} else {
					if ($column != $val[0]) {
						$queries[] = "ALTER TABLE " . table($name) . " RENAME $column TO $val[0]";
					}
					$alter[] = "ALTER $column TYPE$val[1]";
					$sequence_name = $table . "_" . idf_unescape($val[0]) . "_seq";
					$alter[] = "ALTER $column " . ($val[3] ? "SET" . preg_replace('~GENERATED ALWAYS(.*) STORED~', 'EXPRESSION\1', $val[3])
						: (isset($val[6]) ? "SET DEFAULT nextval(" . q($sequence_name) . ")"
						: "DROP DEFAULT" //! change to DROP EXPRESSION with generated columns
					));
					if (isset($val[6])) {
						$sequence = "CREATE SEQUENCE IF NOT EXISTS " . idf_escape($sequence_name) . " OWNED BY " . idf_escape($table) . ".$val[0]";
					}
					$alter[] = "ALTER $column " . ($val[2] == " NULL" ? "DROP NOT" : "SET") . $val[2];
				}
				if ($field[0] != "" || $val5 != "") {
					$queries[] = "COMMENT ON COLUMN " . table($name) . ".$val[0] IS " . ($val5 != "" ? substr($val5, 9) : "''");
				}
			}
		}
		$alter = array_merge($alter, $foreign);
		if ($table == "") {
			$status = "";
			if ($partitioning) {
				$cockroach = (connection()->flavor == 'cockroach');
				$status = " PARTITION BY $partitioning[partition_by]($partitioning[partition])";
				if ($partitioning["partition_by"] == 'HASH') {
					$partitions = +$partitioning["partitions"];
					for ($i=0; $i < $partitions; $i++) {
						$queries[] = "CREATE TABLE " . idf_escape($name . "_$i") . " PARTITION OF " . idf_escape($name) . " FOR VALUES WITH (MODULUS $partitions, REMAINDER $i)";
					}
				} else {
					$prev = "MINVALUE";
					foreach ($partitioning["partition_names"] as $i => $val) {
						$value = $partitioning["partition_values"][$i];
						$partition = " VALUES " . ($partitioning["partition_by"] == 'LIST' ? "IN ($value)" : "FROM ($prev) TO ($value)");
						if ($cockroach) {
							$status .= ($i ? "," : " (") . "\n  PARTITION " . (preg_match('~^DEFAULT$~i', $val) ? $val : idf_escape($val)) . "$partition";
						} else {
							$queries[] = "CREATE TABLE " . idf_escape($name . "_$val") . " PARTITION OF " . idf_escape($name) . " FOR$partition";
						}
						$prev = $value;
					}
					$status .= ($cockroach ? "\n)" : "");
				}
			}
			array_unshift($queries, "CREATE TABLE " . table($name) . " (\n" . implode(",\n", $alter) . "\n)$status");
		} elseif ($alter) {
			array_unshift($queries, "ALTER TABLE " . table($table) . "\n" . implode(",\n", $alter));
		}
		if ($sequence) {
			array_unshift($queries, $sequence);
		}
		if ($comment !== null) {
			$queries[] = "COMMENT ON TABLE " . table($name) . " IS " . q($comment);
		}
		// if ($auto_increment != "") {
			//! $queries[] = "SELECT setval(pg_get_serial_sequence(" . q($name) . ", ), $auto_increment)";
		// }
		foreach ($queries as $query) {
			if (!queries($query)) {
				return false;
			}
		}
		return true;
	}

	function alter_indexes($table, $alter) {
		$create = array();
		$drop = array();
		$queries = array();
		foreach ($alter as $val) {
			if ($val[0] != "INDEX") {
				//! descending UNIQUE indexes result in syntax error
				$create[] = ($val[2] == "DROP"
					? "\nDROP CONSTRAINT " . idf_escape($val[1])
					: "\nADD" . ($val[1] != "" ? " CONSTRAINT " . idf_escape($val[1]) : "") . " $val[0] " . ($val[0] == "PRIMARY" ? "KEY " : "") . "(" . implode(", ", $val[2]) . ")"
				);
			} elseif ($val[2] == "DROP") {
				$drop[] = idf_escape($val[1]);
			} else {
				$queries[] = "CREATE INDEX " . idf_escape($val[1] != "" ? $val[1] : uniqid($table . "_"))
					. " ON " . table($table)
					. ($val[3] ? " USING $val[3]" : "")
					. " (" . implode(", ", $val[2]) . ")"
					. ($val[4] ? " WHERE $val[4]" : "")
				;
			}
		}
		if ($create) {
			array_unshift($queries, "ALTER TABLE " . table($table) . implode(",", $create));
		}
		if ($drop) {
			array_unshift($queries, "DROP INDEX " . implode(", ", $drop));
		}
		foreach ($queries as $query) {
			if (!queries($query)) {
				return false;
			}
		}
		return true;
	}

	function truncate_tables($tables) {
		return queries("TRUNCATE " . implode(", ", array_map('Adminer\table', $tables)));
	}

	function drop_views($views) {
		return drop_tables($views);
	}

	function drop_tables($tables) {
		foreach ($tables as $table) {
			$status = table_status1($table);
			if (!queries("DROP " . strtoupper($status["Engine"]) . " " . table($table))) {
				return false;
			}
		}
		return true;
	}

	function move_tables($tables, $views, $target) {
		foreach (array_merge($tables, $views) as $table) {
			$status = table_status1($table);
			if (!queries("ALTER " . strtoupper($status["Engine"]) . " " . table($table) . " SET SCHEMA " . idf_escape($target))) {
				return false;
			}
		}
		return true;
	}

	function trigger($name, $table) {
		if ($name == "") {
			return array("Statement" => "EXECUTE PROCEDURE ()");
		}
		$columns = array();
		$where = "WHERE trigger_schema = current_schema() AND event_object_table = " . q($table) . " AND trigger_name = " . q($name);
		foreach (get_rows("SELECT * FROM information_schema.triggered_update_columns $where") as $row) {
			$columns[] = $row["event_object_column"];
		}
		$return = array();
		foreach (
			get_rows('SELECT trigger_name AS "Trigger", action_timing AS "Timing", event_manipulation AS "Event", \'FOR EACH \' || action_orientation AS "Type", action_statement AS "Statement"
FROM information_schema.triggers' . "
$where
ORDER BY event_manipulation DESC") as $row
		) {
			if ($columns && $row["Event"] == "UPDATE") {
				$row["Event"] .= " OF";
			}
			$row["Of"] = implode(", ", $columns);
			if ($return) {
				$row["Event"] .= " OR $return[Event]";
			}
			$return = $row;
		}
		return $return;
	}

	function triggers($table) {
		$return = array();
		foreach (get_rows("SELECT * FROM information_schema.triggers WHERE trigger_schema = current_schema() AND event_object_table = " . q($table)) as $row) {
			$trigger = trigger($row["trigger_name"], $table);
			$return[$trigger["Trigger"]] = array($trigger["Timing"], $trigger["Event"]);
		}
		return $return;
	}

	function trigger_options() {
		return array(
			"Timing" => array("BEFORE", "AFTER"),
			"Event" => array("INSERT", "UPDATE", "UPDATE OF", "DELETE", "INSERT OR UPDATE", "INSERT OR UPDATE OF", "DELETE OR INSERT", "DELETE OR UPDATE", "DELETE OR UPDATE OF", "DELETE OR INSERT OR UPDATE", "DELETE OR INSERT OR UPDATE OF"),
			"Type" => array("FOR EACH ROW", "FOR EACH STATEMENT"),
		);
	}

	function routine($name, $type) {
		$rows = get_rows('SELECT routine_definition AS definition, LOWER(external_language) AS language, *
FROM information_schema.routines
WHERE routine_schema = current_schema() AND specific_name = ' . q($name));
		$return = idx($rows, 0, array());
		$return["returns"] = array("type" => $return["type_udt_name"]);
		$return["fields"] = get_rows('SELECT COALESCE(parameter_name, ordinal_position::text) AS field, data_type AS type, character_maximum_length AS length, parameter_mode AS inout
FROM information_schema.parameters
WHERE specific_schema = current_schema() AND specific_name = ' . q($name) . '
ORDER BY ordinal_position');
		return $return;
	}

	function routines() {
		return get_rows('SELECT specific_name AS "SPECIFIC_NAME", routine_type AS "ROUTINE_TYPE", routine_name AS "ROUTINE_NAME", type_udt_name AS "DTD_IDENTIFIER"
FROM information_schema.routines
WHERE routine_schema = current_schema()
ORDER BY SPECIFIC_NAME');
	}

	function routine_languages() {
		return get_vals("SELECT LOWER(lanname) FROM pg_catalog.pg_language");
	}

	function routine_id($name, $row) {
		$return = array();
		foreach ($row["fields"] as $field) {
			$length = $field["length"];
			$return[] = $field["type"] . ($length ? "($length)" : "");
		}
		return idf_escape($name) . "(" . implode(", ", $return) . ")";
	}

	function last_id($result) {
		$row = (is_object($result) ? $result->fetch_row() : array());
		return ($row ? $row[0] : 0);
	}

	function explain($connection, $query) {
		return $connection->query("EXPLAIN $query");
	}

	function found_rows($table_status, $where) {
		if (preg_match("~ rows=([0-9]+)~", get_val("EXPLAIN SELECT * FROM " . idf_escape($table_status["Name"]) . ($where ? " WHERE " . implode(" AND ", $where) : "")), $regs)) {
			return $regs[1];
		}
	}

	function types(): array {
		return get_key_vals(
			"SELECT oid, typname
FROM pg_type
WHERE typnamespace = " . driver()->nsOid . "
AND typtype IN ('b','d','e')
AND typelem = 0"
		);
	}

	function type_values($id) {
		// to get values from type string: unnest(enum_range(NULL::"$type"))
		$enums = get_vals("SELECT enumlabel FROM pg_enum WHERE enumtypid = $id ORDER BY enumsortorder");
		return ($enums ? "'" . implode("', '", array_map('addslashes', $enums)) . "'" : "");
	}

	function schemas() {
		return get_vals("SELECT nspname FROM pg_namespace ORDER BY nspname");
	}

	function get_schema() {
		return get_val("SELECT current_schema()");
	}

	function set_schema($schema, $connection2 = null) {
		if (!$connection2) {
			$connection2 = connection();
		}
		$return = $connection2->query("SET search_path TO " . idf_escape($schema));
		driver()->setUserTypes(types()); //! get types from current_schemas('t')
		return $return;
	}

	// create_sql() produces CREATE TABLE without FK CONSTRAINTs
	// foreign_keys_sql() produces all FK CONSTRAINTs as ALTER TABLE ... ADD CONSTRAINT
	// so that all FKs can be added after all tables have been created, avoiding any need to reorder CREATE TABLE statements in order of their FK dependencies
	function foreign_keys_sql($table) {
		$return = "";

		$status = table_status1($table);
		$fkeys = foreign_keys($table);
		ksort($fkeys);

		foreach ($fkeys as $fkey_name => $fkey) {
			$return .= "ALTER TABLE ONLY " . idf_escape($status['nspname']) . "." . idf_escape($status['Name']) . " ADD CONSTRAINT " . idf_escape($fkey_name) . " $fkey[definition] " . ($fkey['deferrable'] ? 'DEFERRABLE' : 'NOT DEFERRABLE') . ";\n";
		}

		return ($return ? "$return\n" : $return);
	}

	function create_sql($table, $auto_increment, $style) {
		$return_parts = array();
		$sequences = array();

		$status = table_status1($table);
		if (is_view($status)) {
			$view = view($table);
			return rtrim("CREATE VIEW " . idf_escape($table) . " AS $view[select]", ";");
		}
		$fields = fields($table);

		if (count($status) < 2 || empty($fields)) {
			return false;
		}

		$return = "CREATE TABLE " . idf_escape($status['nspname']) . "." . idf_escape($status['Name']) . " (\n    ";

		// fields' definitions
		foreach ($fields as $field) {
			$part = idf_escape($field['field']) . ' ' . $field['full_type']
				. default_value($field)
				. ($field['null'] ? "" : " NOT NULL");
			$return_parts[] = $part;

			// sequences for fields
			if (preg_match('~nextval\(\'([^\']+)\'\)~', $field['default'], $matches)) {
				$sequence_name = $matches[1];
				$sq = first(get_rows((min_version(10)
					? "SELECT *, cache_size AS cache_value FROM pg_sequences WHERE schemaname = current_schema() AND sequencename = " . q(idf_unescape($sequence_name))
					: "SELECT * FROM $sequence_name"
				), null, "-- "));
				$sequences[] = ($style == "DROP+CREATE" ? "DROP SEQUENCE IF EXISTS $sequence_name;\n" : "")
					. "CREATE SEQUENCE $sequence_name INCREMENT $sq[increment_by] MINVALUE $sq[min_value] MAXVALUE $sq[max_value]"
					. ($auto_increment && $sq['last_value'] ? " START " . ($sq["last_value"] + 1) : "")
					. " CACHE $sq[cache_value];"
				;
			}
		}

		// adding sequences before table definition
		if (!empty($sequences)) {
			$return = implode("\n\n", $sequences) . "\n\n$return";
		}

		$primary = "";
		foreach (indexes($table) as $index_name => $index) {
			if ($index['type'] == 'PRIMARY') {
				$primary = $index_name;
				$return_parts[] = "CONSTRAINT " . idf_escape($index_name) . " PRIMARY KEY (" . implode(', ', array_map('Adminer\idf_escape', $index['columns'])) . ")";
			}
		}

		foreach (driver()->checkConstraints($table) as $conname => $consrc) {
			$return_parts[] = "CONSTRAINT " . idf_escape($conname) . " CHECK $consrc";
		}
		$return .= implode(",\n    ", $return_parts) . "\n)";

		$partition = driver()->partitionsInfo($status['Name']);
		if ($partition) {
			$return .= "\nPARTITION BY $partition[partition_by]($partition[partition])";
		}
		//! parse pg_class.relpartbound to create PARTITION OF
		//! don't insert partitioned data twice

		$return .= "\nWITH (oids = " . ($status['Oid'] ? 'true' : 'false') . ");";

		// comments for table & fields
		if ($status['Comment']) {
			$return .= "\n\nCOMMENT ON TABLE " . idf_escape($status['nspname']) . "." . idf_escape($status['Name']) . " IS " . q($status['Comment']) . ";";
		}

		foreach ($fields as $field_name => $field) {
			if ($field['comment']) {
				$return .= "\n\nCOMMENT ON COLUMN " . idf_escape($status['nspname']) . "." . idf_escape($status['Name']) . "." . idf_escape($field_name) . " IS " . q($field['comment']) . ";";
			}
		}

		foreach (get_rows("SELECT indexdef FROM pg_catalog.pg_indexes WHERE schemaname = current_schema() AND tablename = " . q($table) . ($primary ? " AND indexname != " . q($primary) : ""), null, "-- ") as $row) {
			$return .= "\n\n$row[indexdef];";
		}

		return rtrim($return, ';');
	}

	function truncate_sql($table) {
		return "TRUNCATE " . table($table);
	}

	function trigger_sql($table) {
		$status = table_status1($table);
		$return = "";
		foreach (triggers($table) as $trg_id => $trg) {
			$trigger = trigger($trg_id, $status['Name']);
			$return .= "\nCREATE TRIGGER " . idf_escape($trigger['Trigger']) . " $trigger[Timing] $trigger[Event] ON " . idf_escape($status["nspname"]) . "." . idf_escape($status['Name']) . " $trigger[Type] $trigger[Statement];;\n";
		}
		return $return;
	}


	function use_sql($database, $style = "") {
		$name = idf_escape($database);
		$return = "";
		if (preg_match('~CREATE~', $style)) {
			if ($style == "DROP+CREATE") {
				$return = "DROP DATABASE IF EXISTS $name;\n";
			}
			$return .= "CREATE DATABASE $name;\n"; //! get info from pg_database
		}
		return "$return\\connect $name";
	}

	function show_variables() {
		return get_rows("SHOW ALL");
	}

	function process_list() {
		return get_rows("SELECT * FROM pg_stat_activity ORDER BY " . (min_version(9.2) ? "pid" : "procpid"));
	}

	function convert_field($field) {
	}

	function unconvert_field($field, $return) {
		return $return;
	}

	function support($feature) {
		return preg_match('~^(check|columns|comment|database|drop_col|dump|descidx|indexes|kill|partial_indexes|routine|scheme|sequence|sql|table|trigger|type|variables|view'
			. (min_version(9.3) ? '|materializedview' : '')
			. (min_version(11) ? '|procedure' : '')
			. (connection()->flavor == 'cockroach' ? '' : '|processlist') // https://github.com/cockroachdb/cockroach/issues/24745
			. ')$~', $feature)
		;
	}

	function kill_process($val) {
		return queries("SELECT pg_terminate_backend(" . number($val) . ")");
	}

	function connection_id() {
		return "SELECT pg_backend_pid()";
	}

	function max_connections() {
		return get_val("SHOW max_connections");
	}
}

?>
<?php
add_driver("oracle", "Oracle (beta)");

if (isset($_GET["oracle"])) {
	define('Adminer\DRIVER', "oracle");

	if (extension_loaded("oci8") && $_GET["ext"] != "pdo") {
		class Db extends SqlDb {
			public $extension = "oci8";
			public $_current_db;
			private $link;

			function _error($errno, $error) {
				if (ini_bool("html_errors")) {
					$error = html_entity_decode(strip_tags($error));
				}
				$error = preg_replace('~^[^:]*: ~', '', $error);
				$this->error = $error;
			}

			function attach(string $server, string $username, string $password): string {
				$this->link = @oci_new_connect($username, $password, $server, "AL32UTF8");
				if ($this->link) {
					$this->server_info = oci_server_version($this->link);
					return '';
				}
				$error = oci_error();
				return $error["message"];
			}

			function quote(string $string): string {
				return "'" . str_replace("'", "''", $string) . "'";
			}

			function select_db(string $database) {
				$this->_current_db = $database;
				return true;
			}

			function query(string $query, bool $unbuffered = false) {
				$result = oci_parse($this->link, $query);
				$this->error = "";
				if (!$result) {
					$error = oci_error($this->link);
					$this->errno = $error["code"];
					$this->error = $error["message"];
					return false;
				}
				set_error_handler(array($this, '_error'));
				$return = @oci_execute($result);
				restore_error_handler();
				if ($return) {
					if (oci_num_fields($result)) {
						return new Result($result);
					}
					$this->affected_rows = oci_num_rows($result);
					oci_free_statement($result);
				}
				return $return;
			}

			function timeout(int $ms): bool {
				return oci_set_call_timeout($this->link, $ms);
			}
		}

		class Result {
			public $num_rows;
			private $result, $offset = 1;

			function __construct($result) {
				$this->result = $result;
			}

			private function convert($row) {
				foreach ((array) $row as $key => $val) {
					if (is_a($val, 'OCILob') || is_a($val, 'OCI-Lob')) {
						$row[$key] = $val->load();
					}
				}
				return $row;
			}

			function fetch_assoc() {
				return $this->convert(oci_fetch_assoc($this->result));
			}

			function fetch_row() {
				return $this->convert(oci_fetch_row($this->result));
			}

			function fetch_field(): \stdClass {
				$column = $this->offset++;
				$return = new \stdClass;
				$return->name = oci_field_name($this->result, $column);
				$return->type = oci_field_type($this->result, $column); //! map to MySQL numbers
				$return->charsetnr = (preg_match("~raw|blob|bfile~", $return->type) ? 63 : 0); // 63 - binary
				return $return;
			}

			function __destruct() {
				oci_free_statement($this->result);
			}
		}

	} elseif (extension_loaded("pdo_oci")) {
		class Db extends PdoDb {
			public $extension = "PDO_OCI";
			public $_current_db;

			function attach(string $server, string $username, string $password): string {
				return $this->dsn("oci:dbname=//$server;charset=AL32UTF8", $username, $password);
			}

			function select_db(string $database) {
				$this->_current_db = $database;
				return true;
			}
		}

	}



	class Driver extends SqlDriver {
		static $extensions = array("OCI8", "PDO_OCI");
		static $jush = "oracle";

		public $insertFunctions = array( //! no parentheses
			"date" => "current_date",
			"timestamp" => "current_timestamp",
		);
		public $editFunctions = array(
			"number|float|double" => "+/-",
			"date|timestamp" => "+ interval/- interval",
			"char|clob" => "||",
		);

		public $operators = array("=", "<", ">", "<=", ">=", "!=", "LIKE", "LIKE %%", "IN", "IS NULL", "NOT LIKE", "NOT IN", "IS NOT NULL", "SQL");
		public $functions = array("length", "lower", "round", "upper");
		public $grouping = array("avg", "count", "count distinct", "max", "min", "sum");

		function __construct(Db $connection) {
			parent::__construct($connection);
			$this->types = array(
				lang(25) => array("number" => 38, "binary_float" => 12, "binary_double" => 21),
				lang(26) => array("date" => 10, "timestamp" => 29, "interval year" => 12, "interval day" => 28), //! year(), day() to second()
				lang(27) => array("char" => 2000, "varchar2" => 4000, "nchar" => 2000, "nvarchar2" => 4000, "clob" => 4294967295, "nclob" => 4294967295),
				lang(28) => array("raw" => 2000, "long raw" => 2147483648, "blob" => 4294967295, "bfile" => 4294967296),
			);
		}

		//! support empty $set in insert()

		function begin() {
			return true; // automatic start
		}

		function insertUpdate(string $table, array $rows, array $primary) {
			foreach ($rows as $set) {
				$update = array();
				$where = array();
				foreach ($set as $key => $val) {
					$update[] = "$key = $val";
					if (isset($primary[idf_unescape($key)])) {
						$where[] = "$key = $val";
					}
				}
				if (
					!(($where && queries("UPDATE " . table($table) . " SET " . implode(", ", $update) . " WHERE " . implode(" AND ", $where)) && $this->conn->affected_rows)
					|| queries("INSERT INTO " . table($table) . " (" . implode(", ", array_keys($set)) . ") VALUES (" . implode(", ", $set) . ")"))
				) {
					return false;
				}
			}
			return true;
		}

		function hasCStyleEscapes(): bool {
			return true;
		}
	}



	function idf_escape($idf) {
		return '"' . str_replace('"', '""', $idf) . '"';
	}

	function table($idf) {
		return idf_escape($idf);
	}

	function get_databases($flush) {
		return get_vals(
			"SELECT DISTINCT tablespace_name FROM (
SELECT tablespace_name FROM user_tablespaces
UNION SELECT tablespace_name FROM all_tables WHERE tablespace_name IS NOT NULL
)
ORDER BY 1"
		);
	}

	function limit($query, $where, $limit, $offset = 0, $separator = " ") {
		return ($offset ? " * FROM (SELECT t.*, rownum AS rnum FROM (SELECT $query$where) t WHERE rownum <= " . ($limit + $offset) . ") WHERE rnum > $offset"
			: ($limit ? " * FROM (SELECT $query$where) WHERE rownum <= " . ($limit + $offset)
			: " $query$where"
		));
	}

	function limit1($table, $query, $where, $separator = "\n") {
		return " $query$where"; //! limit
	}

	function db_collation($db, $collations) {
		return get_val("SELECT value FROM nls_database_parameters WHERE parameter = 'NLS_CHARACTERSET'"); //! respect $db
	}

	function logged_user() {
		return get_val("SELECT USER FROM DUAL");
	}

	function get_current_db() {
		$db = connection()->_current_db ?: DB;
		unset(connection()->_current_db);
		return $db;
	}

	function where_owner($prefix, $owner = "owner") {
		if (!$_GET["ns"]) {
			return '';
		}
		return "$prefix$owner = sys_context('USERENV', 'CURRENT_SCHEMA')";
	}

	function views_table($columns) {
		$owner = where_owner('');
		return "(SELECT $columns FROM all_views WHERE " . ($owner ?: "rownum < 0") . ")";
	}

	function tables_list() {
		$view = views_table("view_name");
		$owner = where_owner(" AND ");
		return get_key_vals(
			"SELECT table_name, 'table' FROM all_tables WHERE tablespace_name = " . q(DB) . "$owner
UNION SELECT view_name, 'view' FROM $view
ORDER BY 1"
		); //! views don't have schema
	}

	function count_tables($databases) {
		$return = array();
		foreach ($databases as $db) {
			$return[$db] = get_val("SELECT COUNT(*) FROM all_tables WHERE tablespace_name = " . q($db));
		}
		return $return;
	}

	function table_status($name = "") {
		$return = array();
		$search = q($name);
		$db = get_current_db();
		$view = views_table("view_name");
		$owner = where_owner(" AND ");
		foreach (
			get_rows('SELECT table_name "Name", \'table\' "Engine", avg_row_len * num_rows "Data_length", num_rows "Rows" FROM all_tables WHERE tablespace_name = ' . q($db) . $owner . ($name != "" ? " AND table_name = $search" : "") . "
UNION SELECT view_name, 'view', 0, 0 FROM $view" . ($name != "" ? " WHERE view_name = $search" : "") . "
ORDER BY 1") as $row
		) {
			$return[$row["Name"]] = $row;
		}
		return $return;
	}

	function is_view($table_status) {
		return $table_status["Engine"] == "view";
	}

	function fk_support($table_status) {
		return true;
	}

	function fields($table) {
		$return = array();
		$owner = where_owner(" AND ");
		foreach (get_rows("SELECT * FROM all_tab_columns WHERE table_name = " . q($table) . "$owner ORDER BY column_id") as $row) {
			$type = $row["DATA_TYPE"];
			$length = "$row[DATA_PRECISION],$row[DATA_SCALE]";
			if ($length == ",") {
				$length = $row["CHAR_COL_DECL_LENGTH"];
			} //! int
			$return[$row["COLUMN_NAME"]] = array(
				"field" => $row["COLUMN_NAME"],
				"full_type" => $type . ($length ? "($length)" : ""),
				"type" => strtolower($type),
				"length" => $length,
				"default" => $row["DATA_DEFAULT"],
				"null" => ($row["NULLABLE"] == "Y"),
				//! "auto_increment" => false,
				//! "collation" => $row["CHARACTER_SET_NAME"],
				"privileges" => array("insert" => 1, "select" => 1, "update" => 1, "where" => 1, "order" => 1),
				//! "comment" => $row["Comment"],
				//! "primary" => ($row["Key"] == "PRI"),
			);
		}
		return $return;
	}

	function indexes($table, $connection2 = null) {
		$return = array();
		$owner = where_owner(" AND ", "aic.table_owner");
		foreach (
			get_rows("SELECT aic.*, ac.constraint_type, atc.data_default
FROM all_ind_columns aic
LEFT JOIN all_constraints ac ON aic.index_name = ac.constraint_name AND aic.table_name = ac.table_name AND aic.index_owner = ac.owner
LEFT JOIN all_tab_cols atc ON aic.column_name = atc.column_name AND aic.table_name = atc.table_name AND aic.index_owner = atc.owner
WHERE aic.table_name = " . q($table) . "$owner
ORDER BY ac.constraint_type, aic.column_position", $connection2) as $row
		) {
			$index_name = $row["INDEX_NAME"];
			$column_name = $row["DATA_DEFAULT"];
			$column_name = ($column_name ? trim($column_name, '"') : $row["COLUMN_NAME"]); // trim - possibly wrapped in quotes but never contains quotes inside
			$return[$index_name]["type"] = ($row["CONSTRAINT_TYPE"] == "P" ? "PRIMARY" : ($row["CONSTRAINT_TYPE"] == "U" ? "UNIQUE" : "INDEX"));
			$return[$index_name]["columns"][] = $column_name;
			$return[$index_name]["lengths"][] = ($row["CHAR_LENGTH"] && $row["CHAR_LENGTH"] != $row["COLUMN_LENGTH"] ? $row["CHAR_LENGTH"] : null);
			$return[$index_name]["descs"][] = ($row["DESCEND"] && $row["DESCEND"] == "DESC" ? '1' : null);
		}
		return $return;
	}

	function view($name) {
		$view = views_table("view_name, text");
		$rows = get_rows('SELECT text "select" FROM ' . $view . ' WHERE view_name = ' . q($name));
		return reset($rows);
	}

	function collations() {
		return array(); //!
	}

	function information_schema($db) {
		return get_schema() == "INFORMATION_SCHEMA";
	}

	function error() {
		return h(connection()->error); //! highlight sqltext from offset
	}

	function explain($connection, $query) {
		$connection->query("EXPLAIN PLAN FOR $query");
		return $connection->query("SELECT * FROM plan_table");
	}

	function found_rows($table_status, $where) {
	}

	function auto_increment() {
		return "";
	}

	function alter_table($table, $name, $fields, $foreign, $comment, $engine, $collation, $auto_increment, $partitioning) {
		$alter = $drop = array();
		$orig_fields = ($table ? fields($table) : array());
		foreach ($fields as $field) {
			$val = $field[1];
			if ($val && $field[0] != "" && idf_escape($field[0]) != $val[0]) {
				queries("ALTER TABLE " . table($table) . " RENAME COLUMN " . idf_escape($field[0]) . " TO $val[0]");
			}
			$orig_field = $orig_fields[$field[0]];
			if ($val && $orig_field) {
				$old = process_field($orig_field, $orig_field);
				if ($val[2] == $old[2]) {
					$val[2] = "";
				}
			}
			if ($val) {
				$alter[] = ($table != "" ? ($field[0] != "" ? "MODIFY (" : "ADD (") : "  ") . implode($val) . ($table != "" ? ")" : ""); //! error with name change only
			} else {
				$drop[] = idf_escape($field[0]);
			}
		}
		if ($table == "") {
			return queries("CREATE TABLE " . table($name) . " (\n" . implode(",\n", $alter) . "\n)");
		}
		return (!$alter || queries("ALTER TABLE " . table($table) . "\n" . implode("\n", $alter)))
			&& (!$drop || queries("ALTER TABLE " . table($table) . " DROP (" . implode(", ", $drop) . ")"))
			&& ($table == $name || queries("ALTER TABLE " . table($table) . " RENAME TO " . table($name)))
		;
	}

	function alter_indexes($table, $alter) {
		$drop = array();
		$queries = array();
		foreach ($alter as $val) {
			if ($val[0] != "INDEX") {
				$val[2] = preg_replace('~ DESC$~', '', $val[2]);
				$create = ($val[2] == "DROP"
					? "\nDROP CONSTRAINT " . idf_escape($val[1])
					: "\nADD" . ($val[1] != "" ? " CONSTRAINT " . idf_escape($val[1]) : "") . " $val[0] " . ($val[0] == "PRIMARY" ? "KEY " : "") . "(" . implode(", ", $val[2]) . ")"
				);
				array_unshift($queries, "ALTER TABLE " . table($table) . $create);
			} elseif ($val[2] == "DROP") {
				$drop[] = idf_escape($val[1]);
			} else {
				$queries[] = "CREATE INDEX " . idf_escape($val[1] != "" ? $val[1] : uniqid($table . "_")) . " ON " . table($table) . " (" . implode(", ", $val[2]) . ")";
			}
		}
		if ($drop) {
			array_unshift($queries, "DROP INDEX " . implode(", ", $drop));
		}
		foreach ($queries as $query) {
			if (!queries($query)) {
				return false;
			}
		}
		return true;
	}

	function foreign_keys($table) {
		$return = array();
		$query = "SELECT c_list.CONSTRAINT_NAME as NAME,
c_src.COLUMN_NAME as SRC_COLUMN,
c_dest.OWNER as DEST_DB,
c_dest.TABLE_NAME as DEST_TABLE,
c_dest.COLUMN_NAME as DEST_COLUMN,
c_list.DELETE_RULE as ON_DELETE
FROM ALL_CONSTRAINTS c_list, ALL_CONS_COLUMNS c_src, ALL_CONS_COLUMNS c_dest
WHERE c_list.CONSTRAINT_NAME = c_src.CONSTRAINT_NAME
AND c_list.R_CONSTRAINT_NAME = c_dest.CONSTRAINT_NAME
AND c_list.CONSTRAINT_TYPE = 'R'
AND c_src.TABLE_NAME = " . q($table);
		foreach (get_rows($query) as $row) {
			$return[$row['NAME']] = array(
				"db" => $row['DEST_DB'],
				"table" => $row['DEST_TABLE'],
				"source" => array($row['SRC_COLUMN']),
				"target" => array($row['DEST_COLUMN']),
				"on_delete" => $row['ON_DELETE'],
				"on_update" => null,
			);
		}
		return $return;
	}

	function truncate_tables($tables) {
		return apply_queries("TRUNCATE TABLE", $tables);
	}

	function drop_views($views) {
		return apply_queries("DROP VIEW", $views);
	}

	function drop_tables($tables) {
		return apply_queries("DROP TABLE", $tables);
	}

	function last_id($result) {
		return 0; //!
	}

	function schemas() {
		$return = get_vals("SELECT DISTINCT owner FROM dba_segments WHERE owner IN (SELECT username FROM dba_users WHERE default_tablespace NOT IN ('SYSTEM','SYSAUX')) ORDER BY 1");
		return ($return ?: get_vals("SELECT DISTINCT owner FROM all_tables WHERE tablespace_name = " . q(DB) . " ORDER BY 1"));
	}

	function get_schema() {
		return get_val("SELECT sys_context('USERENV', 'SESSION_USER') FROM dual");
	}

	function set_schema($scheme, $connection2 = null) {
		if (!$connection2) {
			$connection2 = connection();
		}
		return $connection2->query("ALTER SESSION SET CURRENT_SCHEMA = " . idf_escape($scheme));
	}

	function show_variables() {
		return get_rows('SELECT name, display_value FROM v$parameter');
	}

	function show_status() {
		$return = array();
		$rows = get_rows('SELECT * FROM v$instance');
		foreach (reset($rows) as $key => $val) {
			$return[] = array($key, $val);
		}
		return $return;
	}

	function process_list() {
		return get_rows('SELECT
	sess.process AS "process",
	sess.username AS "user",
	sess.schemaname AS "schema",
	sess.status AS "status",
	sess.wait_class AS "wait_class",
	sess.seconds_in_wait AS "seconds_in_wait",
	sql.sql_text AS "sql_text",
	sess.machine AS "machine",
	sess.port AS "port"
FROM v$session sess LEFT OUTER JOIN v$sql sql
ON sql.sql_id = sess.sql_id
WHERE sess.type = \'USER\'
ORDER BY PROCESS
');
	}

	function convert_field($field) {
	}

	function unconvert_field($field, $return) {
		return $return;
	}

	function support($feature) {
		return preg_match('~^(columns|database|drop_col|indexes|descidx|processlist|scheme|sql|status|table|variables|view)$~', $feature); //!
	}
}

?>
<?php
/**
* @author Jakub Cernohuby
* @author Vladimir Stastka
* @author Jakub Vrana
*/

add_driver("mssql", "MS SQL");

if (isset($_GET["mssql"])) {
	define('Adminer\DRIVER', "mssql");

	if (extension_loaded("sqlsrv") && $_GET["ext"] != "pdo") {
		class Db extends SqlDb {
			public $extension = "sqlsrv";
			private $link, $result;

			private function get_error() {
				$this->error = "";
				foreach (sqlsrv_errors() as $error) {
					$this->errno = $error["code"];
					$this->error .= "$error[message]\n";
				}
				$this->error = rtrim($this->error);
			}

			function attach(string $server, string $username, string $password): string {
				$connection_info = array("UID" => $username, "PWD" => $password, "CharacterSet" => "UTF-8");
				$ssl = adminer()->connectSsl();
				if (isset($ssl["Encrypt"])) {
					$connection_info["Encrypt"] = $ssl["Encrypt"];
				}
				if (isset($ssl["TrustServerCertificate"])) {
					$connection_info["TrustServerCertificate"] = $ssl["TrustServerCertificate"];
				}
				$db = adminer()->database();
				if ($db != "") {
					$connection_info["Database"] = $db;
				}
				list($host, $port) = host_port($server);
				$this->link = @sqlsrv_connect($host . ($port ? ",$port" : ""), $connection_info);
				if ($this->link) {
					$info = sqlsrv_server_info($this->link);
					$this->server_info = $info['SQLServerVersion'];
				} else {
					$this->get_error();
				}
				return ($this->link ? '' : $this->error);
			}

			function quote(string $string): string {
				$unicode = strlen($string) != strlen(utf8_decode($string));
				return ($unicode ? "N" : "") . "'" . str_replace("'", "''", $string) . "'";
			}

			function select_db(string $database) {
				return $this->query(use_sql($database));
			}

			function query(string $query, bool $unbuffered = false) {
				$result = sqlsrv_query($this->link, $query); //! , array(), ($unbuffered ? array() : array("Scrollable" => "keyset"))
				$this->error = "";
				if (!$result) {
					$this->get_error();
					return false;
				}
				return $this->store_result($result);
			}

			function multi_query(string $query) {
				$this->result = sqlsrv_query($this->link, $query);
				$this->error = "";
				if (!$this->result) {
					$this->get_error();
					return false;
				}
				return true;
			}

			function store_result($result = null) {
				if (!$result) {
					$result = $this->result;
				}
				if (!$result) {
					return false;
				}
				if (sqlsrv_field_metadata($result)) {
					return new Result($result);
				}
				$this->affected_rows = sqlsrv_rows_affected($result);
				return true;
			}

			function next_result(): bool {
				return $this->result ? !!sqlsrv_next_result($this->result) : false;
			}
		}

		class Result {
			public $num_rows;
			private $result, $offset = 0, $fields;

			function __construct($result) {
				$this->result = $result;
				// $this->num_rows = sqlsrv_num_rows($result); // available only in scrollable results
			}

			private function convert($row) {
				foreach ((array) $row as $key => $val) {
					if (is_a($val, 'DateTime')) {
						$row[$key] = $val->format("Y-m-d H:i:s");
					}
					//! stream
				}
				return $row;
			}

			function fetch_assoc() {
				return $this->convert(sqlsrv_fetch_array($this->result, SQLSRV_FETCH_ASSOC));
			}

			function fetch_row() {
				return $this->convert(sqlsrv_fetch_array($this->result, SQLSRV_FETCH_NUMERIC));
			}

			function fetch_field(): \stdClass {
				if (!$this->fields) {
					$this->fields = sqlsrv_field_metadata($this->result);
				}
				$field = $this->fields[$this->offset++];
				$return = new \stdClass;
				$return->name = $field["Name"];
				$return->type = ($field["Type"] == 1 ? 254 : 15);
				$return->charsetnr = 0;
				return $return;
			}

			function seek($offset) {
				for ($i=0; $i < $offset; $i++) {
					sqlsrv_fetch($this->result); // SQLSRV_SCROLL_ABSOLUTE added in sqlsrv 1.1
				}
			}

			function __destruct() {
				sqlsrv_free_stmt($this->result);
			}
		}

		function last_id($result) {
			return get_val("SELECT SCOPE_IDENTITY()"); // @@IDENTITY can return trigger INSERT
		}

		function explain($connection, $query) {
			$connection->query("SET SHOWPLAN_ALL ON");
			$return = $connection->query($query);
			$connection->query("SET SHOWPLAN_ALL OFF"); // connection is used also for indexes
			return $return;
		}

	} else {
		abstract class MssqlDb extends PdoDb {
			function select_db(string $database) {
				// database selection is separated from the connection so dbname in DSN can't be used
				return $this->query(use_sql($database));
			}

			function lastInsertId() {
				return $this->pdo->lastInsertId();
			}
		}

		function last_id($result) {
			return connection()->lastInsertId();
		}

		function explain($connection, $query) {
		}

		if (extension_loaded("pdo_sqlsrv")) {
			class Db extends MssqlDb {
				public $extension = "PDO_SQLSRV";

				function attach(string $server, string $username, string $password): string {
					list($host, $port) = host_port($server);
					return $this->dsn("sqlsrv:Server=$host" . ($port ? ",$port" : ""), $username, $password);
				}
			}

		} elseif (extension_loaded("pdo_dblib")) {
			class Db extends MssqlDb {
				public $extension = "PDO_DBLIB";

				function attach(string $server, string $username, string $password): string {
					list($host, $port) = host_port($server);
					return $this->dsn("dblib:charset=utf8;host=$host" . ($port ? (is_numeric($port) ? ";port=" : ";unix_socket=") . $port : ""), $username, $password);
				}
			}
		}
	}


	class Driver extends SqlDriver {
		static $extensions = array("SQLSRV", "PDO_SQLSRV", "PDO_DBLIB");
		static $jush = "mssql";

		public $insertFunctions = array("date|time" => "getdate");
		public $editFunctions = array(
			"int|decimal|real|float|money|datetime" => "+/-",
			"char|text" => "+",
		);

		public $operators = array("=", "<", ">", "<=", ">=", "!=", "LIKE", "LIKE %%", "IN", "IS NULL", "NOT LIKE", "NOT IN", "IS NOT NULL");
		public $functions = array("len", "lower", "round", "upper");
		public $grouping = array("avg", "count", "count distinct", "max", "min", "sum");
		public $generated = array("PERSISTED", "VIRTUAL");
		public $onActions = "NO ACTION|CASCADE|SET NULL|SET DEFAULT";

		static function connect(string $server, string $username, string $password) {
			if ($server == "") {
				$server = "localhost:1433";
			}
			return parent::connect($server, $username, $password);
		}

		function __construct(Db $connection) {
			parent::__construct($connection);
			$this->types = array( //! use sys.types
				lang(25) => array("tinyint" => 3, "smallint" => 5, "int" => 10, "bigint" => 20, "bit" => 1, "decimal" => 0, "real" => 12, "float" => 53, "smallmoney" => 10, "money" => 20),
				lang(26) => array("date" => 10, "smalldatetime" => 19, "datetime" => 19, "datetime2" => 19, "time" => 8, "datetimeoffset" => 10),
				lang(27) => array("char" => 8000, "varchar" => 8000, "text" => 2147483647, "nchar" => 4000, "nvarchar" => 4000, "ntext" => 1073741823),
				lang(28) => array("binary" => 8000, "varbinary" => 8000, "image" => 2147483647),
			);
		}

		function insertUpdate(string $table, array $rows, array $primary) {
			$fields = fields($table);
			$update = array();
			$where = array();
			$set = reset($rows);
			$columns = "c" . implode(", c", range(1, count($set)));
			$c = 0;
			$insert = array();
			foreach ($set as $key => $val) {
				$c++;
				$name = idf_unescape($key);
				if (!$fields[$name]["auto_increment"]) {
					$insert[$key] = "c$c";
				}
				if (isset($primary[$name])) {
					$where[] = "$key = c$c";
				} else {
					$update[] = "$key = c$c";
				}
			}
			$values = array();
			foreach ($rows as $set) {
				$values[] = "(" . implode(", ", $set) . ")";
			}
			if ($where) {
				$identity = queries("SET IDENTITY_INSERT " . table($table) . " ON");
				$return = queries(
					"MERGE " . table($table) . " USING (VALUES\n\t" . implode(",\n\t", $values) . "\n) AS source ($columns) ON " . implode(" AND ", $where) //! source, c1 - possible conflict
					. ($update ? "\nWHEN MATCHED THEN UPDATE SET " . implode(", ", $update) : "")
					. "\nWHEN NOT MATCHED THEN INSERT (" . implode(", ", array_keys($identity ? $set : $insert)) . ") VALUES (" . ($identity ? $columns : implode(", ", $insert)) . ");" // ; is mandatory
				);
				if ($identity) {
					queries("SET IDENTITY_INSERT " . table($table) . " OFF");
				}
			} else {
				$return = queries("INSERT INTO " . table($table) . " (" . implode(", ", array_keys($set)) . ") VALUES\n" . implode(",\n", $values));
			}
			return $return;
		}

		function begin() {
			return queries("BEGIN TRANSACTION");
		}

		function tableHelp(string $name, bool $is_view = false) {
			$links = array(
				"sys" => "catalog-views/sys-",
				"INFORMATION_SCHEMA" => "information-schema-views/",
			);
			$link = $links[get_schema()];
			if ($link) {
				return "relational-databases/system-$link" . preg_replace('~_~', '-', strtolower($name)) . "-transact-sql";
			}
		}
	}



	function idf_escape($idf) {
		return "[" . str_replace("]", "]]", $idf) . "]";
	}

	function table($idf) {
		return ($_GET["ns"] != "" ? idf_escape($_GET["ns"]) . "." : "") . idf_escape($idf);
	}

	function get_databases($flush) {
		return get_vals("SELECT name FROM sys.databases WHERE name NOT IN ('master', 'tempdb', 'model', 'msdb')");
	}

	function limit($query, $where, $limit, $offset = 0, $separator = " ") {
		return ($limit ? " TOP (" . ($limit + $offset) . ")" : "") . " $query$where"; // seek later
	}

	function limit1($table, $query, $where, $separator = "\n") {
		return limit($query, $where, 1, 0, $separator);
	}

	function db_collation($db, $collations) {
		return get_val("SELECT collation_name FROM sys.databases WHERE name = " . q($db));
	}

	function logged_user() {
		return get_val("SELECT SUSER_NAME()");
	}

	function tables_list() {
		return get_key_vals("SELECT name, type_desc FROM sys.all_objects WHERE schema_id = SCHEMA_ID(" . q(get_schema()) . ") AND type IN ('S', 'U', 'V') ORDER BY name");
	}

	function count_tables($databases) {
		$return = array();
		foreach ($databases as $db) {
			connection()->select_db($db);
			$return[$db] = get_val("SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES");
		}
		return $return;
	}

	function table_status($name = "") {
		$return = array();
		foreach (
			get_rows("SELECT ao.name AS Name, ao.type_desc AS Engine, (SELECT value FROM fn_listextendedproperty(default, 'SCHEMA', schema_name(schema_id), 'TABLE', ao.name, null, null)) AS Comment
FROM sys.all_objects AS ao
WHERE schema_id = SCHEMA_ID(" . q(get_schema()) . ") AND type IN ('S', 'U', 'V') " . ($name != "" ? "AND name = " . q($name) : "ORDER BY name")) as $row
		) {
			$return[$row["Name"]] = $row;
		}
		return $return;
	}

	function is_view($table_status) {
		return $table_status["Engine"] == "VIEW";
	}

	function fk_support($table_status) {
		return true;
	}

	function fields($table) {
		$comments = get_key_vals("SELECT objname, cast(value as varchar(max)) FROM fn_listextendedproperty('MS_DESCRIPTION', 'schema', " . q(get_schema()) . ", 'table', " . q($table) . ", 'column', NULL)");
		$return = array();
		$table_id = get_val("SELECT object_id FROM sys.all_objects WHERE schema_id = SCHEMA_ID(" . q(get_schema()) . ") AND type IN ('S', 'U', 'V') AND name = " . q($table));
		foreach (
			get_rows("SELECT c.max_length, c.precision, c.scale, c.name, c.is_nullable, c.is_identity, c.collation_name, t.name type, d.definition [default], d.name default_constraint, i.is_primary_key
FROM sys.all_columns c
JOIN sys.types t ON c.user_type_id = t.user_type_id
LEFT JOIN sys.default_constraints d ON c.default_object_id = d.object_id
LEFT JOIN sys.index_columns ic ON c.object_id = ic.object_id AND c.column_id = ic.column_id
LEFT JOIN sys.indexes i ON ic.object_id = i.object_id AND ic.index_id = i.index_id
WHERE c.object_id = " . q($table_id)) as $row
		) {
			$type = $row["type"];
			$length = (preg_match("~char|binary~", $type)
				? intval($row["max_length"]) / ($type[0] == 'n' ? 2 : 1)
				: ($type == "decimal" ? "$row[precision],$row[scale]" : "")
			);
			$return[$row["name"]] = array(
				"field" => $row["name"],
				"full_type" => $type . ($length ? "($length)" : ""),
				"type" => $type,
				"length" => $length,
				"default" => (preg_match("~^\('(.*)'\)$~", $row["default"], $match) ? str_replace("''", "'", $match[1]) : $row["default"]),
				"default_constraint" => $row["default_constraint"],
				"null" => $row["is_nullable"],
				"auto_increment" => $row["is_identity"],
				"collation" => $row["collation_name"],
				"privileges" => array("insert" => 1, "select" => 1, "update" => 1, "where" => 1, "order" => 1),
				"primary" => $row["is_primary_key"],
				"comment" => $comments[$row["name"]],
			);
		}
		foreach (get_rows("SELECT * FROM sys.computed_columns WHERE object_id = " . q($table_id)) as $row) {
			$return[$row["name"]]["generated"] = ($row["is_persisted"] ? "PERSISTED" : "VIRTUAL");
			$return[$row["name"]]["default"] = $row["definition"];
		}
		return $return;
	}

	function indexes($table, $connection2 = null) {
		$return = array();
		// sp_statistics doesn't return information about primary key
		foreach (
			get_rows("SELECT i.name, key_ordinal, is_unique, is_primary_key, c.name AS column_name, is_descending_key
FROM sys.indexes i
INNER JOIN sys.index_columns ic ON i.object_id = ic.object_id AND i.index_id = ic.index_id
INNER JOIN sys.columns c ON ic.object_id = c.object_id AND ic.column_id = c.column_id
WHERE OBJECT_NAME(i.object_id) = " . q($table), $connection2) as $row
		) {
			$name = $row["name"];
			$return[$name]["type"] = ($row["is_primary_key"] ? "PRIMARY" : ($row["is_unique"] ? "UNIQUE" : "INDEX"));
			$return[$name]["lengths"] = array();
			$return[$name]["columns"][$row["key_ordinal"]] = $row["column_name"];
			$return[$name]["descs"][$row["key_ordinal"]] = ($row["is_descending_key"] ? '1' : null);
		}
		return $return;
	}

	function view($name) {
		return array("select" => preg_replace('~^(?:[^[]|\[[^]]*])*\s+AS\s+~isU', '', get_val("SELECT VIEW_DEFINITION FROM INFORMATION_SCHEMA.VIEWS WHERE TABLE_SCHEMA = SCHEMA_NAME() AND TABLE_NAME = " . q($name))));
	}

	function collations() {
		$return = array();
		foreach (get_vals("SELECT name FROM fn_helpcollations()") as $collation) {
			$return[preg_replace('~_.*~', '', $collation)][] = $collation;
		}
		return $return;
	}

	function information_schema($db) {
		return get_schema() == "INFORMATION_SCHEMA";
	}

	function error() {
		return nl_br(h(preg_replace('~^(\[[^]]*])+~m', '', connection()->error)));
	}

	function create_database($db, $collation) {
		return queries("CREATE DATABASE " . idf_escape($db) . (preg_match('~^[a-z0-9_]+$~i', $collation) ? " COLLATE $collation" : ""));
	}

	function drop_databases($databases) {
		return queries("DROP DATABASE " . implode(", ", array_map('Adminer\idf_escape', $databases)));
	}

	function rename_database($name, $collation) {
		if (preg_match('~^[a-z0-9_]+$~i', $collation)) {
			queries("ALTER DATABASE " . idf_escape(DB) . " COLLATE $collation");
		}
		queries("ALTER DATABASE " . idf_escape(DB) . " MODIFY NAME = " . idf_escape($name));
		return true; //! false negative "The database name 'test2' has been set."
	}

	function auto_increment() {
		return " IDENTITY" . ($_POST["Auto_increment"] != "" ? "(" . number($_POST["Auto_increment"]) . ",1)" : "") . " PRIMARY KEY";
	}

	function alter_table($table, $name, $fields, $foreign, $comment, $engine, $collation, $auto_increment, $partitioning) {
		$alter = array();
		$comments = array();
		$orig_fields = fields($table);
		foreach ($fields as $field) {
			$column = idf_escape($field[0]);
			$val = $field[1];
			if (!$val) {
				$alter["DROP"][] = " COLUMN $column";
			} else {
				$val[1] = preg_replace("~( COLLATE )'(\\w+)'~", '\1\2', $val[1]);
				$comments[$field[0]] = $val[5];
				unset($val[5]);
				if (preg_match('~ AS ~', $val[3])) {
					unset($val[1], $val[2]);
				}
				if ($field[0] == "") {
					$alter["ADD"][] = "\n  " . implode("", $val) . ($table == "" ? substr($foreign[$val[0]], 16 + strlen($val[0])) : ""); // 16 - strlen("  FOREIGN KEY ()")
				} else {
					$default = $val[3];
					unset($val[3]); // default values are set separately
					unset($val[6]); //! identity can't be removed
					if ($column != $val[0]) {
						queries("EXEC sp_rename " . q(table($table) . ".$column") . ", " . q(idf_unescape($val[0])) . ", 'COLUMN'");
					}
					$alter["ALTER COLUMN " . implode("", $val)][] = "";
					$orig_field = $orig_fields[$field[0]];
					if (default_value($orig_field) != $default) {
						if ($orig_field["default"] !== null) {
							$alter["DROP"][] = " " . idf_escape($orig_field["default_constraint"]);
						}
						if ($default) {
							$alter["ADD"][] = "\n $default FOR $column";
						}
					}
				}
			}
		}
		if ($table == "") {
			return queries("CREATE TABLE " . table($name) . " (" . implode(",", (array) $alter["ADD"]) . "\n)");
		}
		if ($table != $name) {
			queries("EXEC sp_rename " . q(table($table)) . ", " . q($name));
		}
		if ($foreign) {
			$alter[""] = $foreign;
		}
		foreach ($alter as $key => $val) {
			if (!queries("ALTER TABLE " . table($name) . " $key" . implode(",", $val))) {
				return false;
			}
		}
		foreach ($comments as $key => $val) {
			$comment = substr($val, 9); // 9 - strlen(" COMMENT ")
			queries("EXEC sp_dropextendedproperty @name = N'MS_Description', @level0type = N'Schema', @level0name = " . q(get_schema()) . ", @level1type = N'Table', @level1name = " . q($name) . ", @level2type = N'Column', @level2name = " . q($key));
			queries("EXEC sp_addextendedproperty
@name = N'MS_Description',
@value = $comment,
@level0type = N'Schema',
@level0name = " . q(get_schema()) . ",
@level1type = N'Table',
@level1name = " . q($name) . ",
@level2type = N'Column',
@level2name = " . q($key))
			;
		}
		return true;
	}

	function alter_indexes($table, $alter) {
		$index = array();
		$drop = array();
		foreach ($alter as $val) {
			if ($val[2] == "DROP") {
				if ($val[0] == "PRIMARY") { //! sometimes used also for UNIQUE
					$drop[] = idf_escape($val[1]);
				} else {
					$index[] = idf_escape($val[1]) . " ON " . table($table);
				}
			} elseif (
				!queries(($val[0] != "PRIMARY"
					? "CREATE $val[0] " . ($val[0] != "INDEX" ? "INDEX " : "") . idf_escape($val[1] != "" ? $val[1] : uniqid($table . "_")) . " ON " . table($table)
					: "ALTER TABLE " . table($table) . " ADD PRIMARY KEY"
				) . " (" . implode(", ", $val[2]) . ")")
			) {
				return false;
			}
		}
		return (!$index || queries("DROP INDEX " . implode(", ", $index)))
			&& (!$drop || queries("ALTER TABLE " . table($table) . " DROP " . implode(", ", $drop)))
		;
	}

	function found_rows($table_status, $where) {
	}

	function foreign_keys($table) {
		$return = array();
		$on_actions = array("CASCADE", "NO ACTION", "SET NULL", "SET DEFAULT");
		foreach (get_rows("EXEC sp_fkeys @fktable_name = " . q($table) . ", @fktable_owner = " . q(get_schema())) as $row) {
			$foreign_key = &$return[$row["FK_NAME"]];
			$foreign_key["db"] = $row["PKTABLE_QUALIFIER"];
			$foreign_key["ns"] = $row["PKTABLE_OWNER"];
			$foreign_key["table"] = $row["PKTABLE_NAME"];
			$foreign_key["on_update"] = $on_actions[$row["UPDATE_RULE"]];
			$foreign_key["on_delete"] = $on_actions[$row["DELETE_RULE"]];
			$foreign_key["source"][] = $row["FKCOLUMN_NAME"];
			$foreign_key["target"][] = $row["PKCOLUMN_NAME"];
		}
		return $return;
	}

	function truncate_tables($tables) {
		return apply_queries("TRUNCATE TABLE", $tables);
	}

	function drop_views($views) {
		return queries("DROP VIEW " . implode(", ", array_map('Adminer\table', $views)));
	}

	function drop_tables($tables) {
		return queries("DROP TABLE " . implode(", ", array_map('Adminer\table', $tables)));
	}

	function move_tables($tables, $views, $target) {
		return apply_queries("ALTER SCHEMA " . idf_escape($target) . " TRANSFER", array_merge($tables, $views));
	}

	function trigger($name, $table) {
		if ($name == "") {
			return array();
		}
		$rows = get_rows(
			"SELECT s.name [Trigger],
CASE WHEN OBJECTPROPERTY(s.id, 'ExecIsInsertTrigger') = 1 THEN 'INSERT' WHEN OBJECTPROPERTY(s.id, 'ExecIsUpdateTrigger') = 1 THEN 'UPDATE' WHEN OBJECTPROPERTY(s.id, 'ExecIsDeleteTrigger') = 1 THEN 'DELETE' END [Event],
CASE WHEN OBJECTPROPERTY(s.id, 'ExecIsInsteadOfTrigger') = 1 THEN 'INSTEAD OF' ELSE 'AFTER' END [Timing],
c.text
FROM sysobjects s
JOIN syscomments c ON s.id = c.id
WHERE s.xtype = 'TR' AND s.name = " . q($name)
		); // triggers are not schema-scoped
		$return = reset($rows);
		if ($return) {
			$return["Statement"] = preg_replace('~^.+\s+AS\s+~isU', '', $return["text"]); //! identifiers, comments
		}
		return $return;
	}

	function triggers($table) {
		$return = array();
		foreach (
			get_rows("SELECT sys1.name,
CASE WHEN OBJECTPROPERTY(sys1.id, 'ExecIsInsertTrigger') = 1 THEN 'INSERT' WHEN OBJECTPROPERTY(sys1.id, 'ExecIsUpdateTrigger') = 1 THEN 'UPDATE' WHEN OBJECTPROPERTY(sys1.id, 'ExecIsDeleteTrigger') = 1 THEN 'DELETE' END [Event],
CASE WHEN OBJECTPROPERTY(sys1.id, 'ExecIsInsteadOfTrigger') = 1 THEN 'INSTEAD OF' ELSE 'AFTER' END [Timing]
FROM sysobjects sys1
JOIN sysobjects sys2 ON sys1.parent_obj = sys2.id
WHERE sys1.xtype = 'TR' AND sys2.name = " . q($table)) as $row
		) { // triggers are not schema-scoped
			$return[$row["name"]] = array($row["Timing"], $row["Event"]);
		}
		return $return;
	}

	function trigger_options() {
		return array(
			"Timing" => array("AFTER", "INSTEAD OF"),
			"Event" => array("INSERT", "UPDATE", "DELETE"),
			"Type" => array("AS"),
		);
	}

	function schemas() {
		return get_vals("SELECT name FROM sys.schemas");
	}

	function get_schema() {
		if ($_GET["ns"] != "") {
			return $_GET["ns"];
		}
		return get_val("SELECT SCHEMA_NAME()");
	}

	function set_schema($schema) {
		$_GET["ns"] = $schema;
		return true; // ALTER USER is permanent
	}

	function create_sql($table, $auto_increment, $style) {
		if (is_view(table_status1($table))) {
			$view = view($table);
			return "CREATE VIEW " . table($table) . " AS $view[select]";
		}
		$fields = array();
		$primary = false;
		foreach (fields($table) as $name => $field) {
			$val = process_field($field, $field);
			if ($val[6]) {
				$primary = true;
			}
			$fields[] = implode("", $val);
		}
		foreach (indexes($table) as $name => $index) {
			if (!$primary || $index["type"] != "PRIMARY") {
				$columns = array();
				foreach ($index["columns"] as $key => $val) {
					$columns[] = idf_escape($val) . ($index["descs"][$key] ? " DESC" : "");
				}
				$name = idf_escape($name);
				$fields[] = ($index["type"] == "INDEX" ? "INDEX $name" : "CONSTRAINT $name " . ($index["type"] == "UNIQUE" ? "UNIQUE" : "PRIMARY KEY")) . " (" . implode(", ", $columns) . ")";
			}
		}
		foreach (driver()->checkConstraints($table) as $name => $check) {
			$fields[] = "CONSTRAINT " . idf_escape($name) . " CHECK ($check)";
		}
		return "CREATE TABLE " . table($table) . " (\n\t" . implode(",\n\t", $fields) . "\n)";
	}

	function foreign_keys_sql($table) {
		$fields = array();
		foreach (foreign_keys($table) as $foreign) {
			$fields[] = ltrim(format_foreign_key($foreign));
		}
		return ($fields ? "ALTER TABLE " . table($table) . " ADD\n\t" . implode(",\n\t", $fields) . ";\n\n" : "");
	}

	function truncate_sql($table) {
		return "TRUNCATE TABLE " . table($table);
	}

	function use_sql($database, $style = "") {
		return "USE " . idf_escape($database);
	}

	function trigger_sql($table) {
		$return = "";
		foreach (triggers($table) as $name => $trigger) {
			$return .= create_trigger(" ON " . table($table), trigger($name, $table)) . ";";
		}
		return $return;
	}

	function convert_field($field) {
	}

	function unconvert_field($field, $return) {
		return $return;
	}

	function support($feature) {
		return preg_match('~^(check|comment|columns|database|drop_col|dump|indexes|descidx|scheme|sql|table|trigger|view|view_trigger)$~', $feature); //! routine|
	}
}

?>
<?php
// any method change in this file should be transferred to editor/include/adminer.inc.php

/** Default Adminer plugin; it should call methods via adminer()->f() instead of $this->f() to give chance to other plugins */
class Adminer {
	/** @var Adminer|Plugins */ static $instance;
	/** @visibility protected(set) */ public string $error = ''; // HTML

	/** Name in title and navigation
	* @return string HTML code
	*/
	function name(): string {
		return "<a href='https://www.adminer.org/'" . target_blank() . " id='h1'><img src='" . h(preg_replace("~\\?.*~", "", ME) . "?file=logo.png&version=5.4.1-dev") . "' width='24' height='24' alt='' id='logo'>Adminer</a>";
	}

	/** Connection parameters
	* @return array{string, string, string}
	*/
	function credentials(): array {
		return array(SERVER, $_GET["username"], get_password());
	}

	/** Get SSL connection options
	* @return string[]|void
	*/
	function connectSsl() {
	}

	/** Get key used for permanent login
	* @return string cryptic string which gets combined with password or '' in case of an error
	*/
	function permanentLogin(bool $create = false): string {
		return password_file($create);
	}

	/** Return key used to group brute force attacks; behind a reverse proxy, you want to return the last part of X-Forwarded-For */
	function bruteForceKey(): string {
		return $_SERVER["REMOTE_ADDR"];
	}

	/** Get server name displayed in breadcrumbs
	* @return string HTML code or null
	*/
	function serverName(?string $server): string {
		return h($server);
	}

	/** Identifier of selected database */
	function database(): ?string {
		// should be used everywhere instead of DB
		return DB;
	}

	/** Get cached list of databases
	* @return list<string>
	*/
	function databases(bool $flush = true): array {
		return get_databases($flush);
	}

	/** Print links after list of plugins */
	function pluginsLinks(): void {
	}

	/** Operators used in select
	* @return list<string> operators
	*/
	function operators(): array {
		return driver()->operators;
	}

	/** Get list of schemas
	* @return list<string>
	*/
	function schemas(): array {
		return schemas();
	}

	/** Specify limit for waiting on some slow queries like DB list
	* @return float number of seconds
	*/
	function queryTimeout(): float {
		return 2;
	}

	/** Called after connecting and selecting a database */
	function afterConnect(): void {
	}

	/** Headers to send before HTML output */
	function headers(): void {
	}

	/** Get Content Security Policy headers
	* @param list<string[]> $csp of arrays with directive name in key, allowed sources in value
	* @return list<string[]> same as $csp
	*/
	function csp(array $csp): array {
		return $csp;
	}

	/** Print HTML code inside <head>
	* @param bool $dark dark CSS: false to disable, true to force, null to base on user preferences
	* @return bool true to link favicon.ico
	*/
	function head(?bool $dark = null): bool {
		// this is matched by compile.php
		
		
		return true;
	}

	/** Print extra classes in <body class>; must start with a space */
	function bodyClass(): void {
		echo " adminer";
	}

	/** Get URLs of the CSS files
	* @return string[] key is URL, value is either 'light' (supports only light color scheme), 'dark' or '' (both)
	*/
	function css(): array {
		$return = array();
		foreach (array("", "-dark") as $mode) {
			$filename = "adminer$mode.css";
			if (file_exists($filename)) {
				$file = file_get_contents($filename);
				$return["$filename?v=" . crc32($file)] = ($mode
					? "dark"
					: (preg_match('~prefers-color-scheme:\s*dark~', $file) ? '' : 'light')
				);
			}
		}
		return $return;
	}

	/** Print login form */
	function loginForm(): void {
		echo "<table class='layout'>\n";
		// this is matched by compile.php
		echo adminer()->loginFormField('driver', '<tr><th>' . lang(31) . '<td>', html_select("auth[driver]", SqlDriver::$drivers, DRIVER, "loginDriver(this);"));
		echo adminer()->loginFormField('server', '<tr><th>' . lang(32) . '<td>', '<input name="auth[server]" value="' . h(SERVER) . '" title="hostname[:port]" placeholder="localhost" autocapitalize="off">');
		// this is matched by compile.php
		echo adminer()->loginFormField('username', '<tr><th>' . lang(33) . '<td>', '<input name="auth[username]" id="username" autofocus value="' . h($_GET["username"]) . '" autocomplete="username" autocapitalize="off">' . script("const authDriver = qs('#username').form['auth[driver]']; authDriver && authDriver.onchange();"));
		echo adminer()->loginFormField('password', '<tr><th>' . lang(34) . '<td>', '<input type="password" name="auth[password]" autocomplete="current-password">');
		echo adminer()->loginFormField('db', '<tr><th>' . lang(35) . '<td>', '<input name="auth[db]" value="' . h($_GET["db"]) . '" autocapitalize="off">');
		echo "</table>\n";
		echo "<p><input type='submit' value='" . lang(36) . "'>\n";
		echo checkbox("auth[permanent]", 1, $_COOKIE["adminer_permanent"], lang(37)) . "\n";
	}

	/** Get login form field
	* @param string $heading HTML
	* @param string $value HTML
	*/
	function loginFormField(string $name, string $heading, string $value): string {
		return $heading . $value . "\n";
	}

	/** Authorize the user
	* @return mixed true for success, string for error message, false for unknown error
	*/
	function login(string $login, string $password) {
		if ($password == "") {
			return lang(38, target_blank());
		}
		return true;
	}

	/** Table caption used in navigation and headings
	* @param TableStatus $tableStatus
	* @return string HTML code, "" to ignore table
	*/
	function tableName(array $tableStatus): string {
		return h($tableStatus["Name"]);
	}

	/** Field caption used in select and edit
	* @param Field|RoutineField $field
	* @param int $order order of column in select
	* @return string HTML code, "" to ignore field
	*/
	function fieldName(array $field, int $order = 0): string {
		$type = $field["full_type"];
		$comment = $field["comment"];
		return '<span title="' . h($type . ($comment != "" ? ($type ? ": " : "") . $comment : '')) . '">' . h($field["field"]) . '</span>';
	}

	/** Print links after select heading
	* @param TableStatus $tableStatus
	* @param ?string $set new item options, NULL for no new item
	*/
	function selectLinks(array $tableStatus, ?string $set = ""): void {
		$name = $tableStatus["Name"];
		echo '<p class="links">';
		$links = array("select" => lang(39));
		if (support("table") || support("indexes")) {
			$links["table"] = lang(40);
		}
		$is_view = false;
		if (support("table")) {
			$is_view = is_view($tableStatus);
			if (!$is_view) {
				$links["create"] = lang(41);
			} elseif (support("view")) {
				$links["view"] = lang(42);
			}
		}
		if ($set !== null) {
			$links["edit"] = lang(43);
		}
		foreach ($links as $key => $val) {
			echo " <a href='" . h(ME) . "$key=" . urlencode($name) . ($key == "edit" ? $set : "") . "'" . bold(isset($_GET[$key])) . ">$val</a>";
		}
		echo doc_link(array(JUSH => driver()->tableHelp($name, $is_view)), "?");
		echo "\n";
	}

	/** Get foreign keys for table
	* @return ForeignKey[] same format as foreign_keys()
	*/
	function foreignKeys(string $table): array {
		return foreign_keys($table);
	}

	/** Find backward keys for table
	* @return BackwardKey[]
	*/
	function backwardKeys(string $table, string $tableName): array {
		return array();
	}

	/** Print backward keys for row
	* @param BackwardKey[] $backwardKeys
	* @param string[] $row
	*/
	function backwardKeysPrint(array $backwardKeys, array $row): void {
	}

	/** Query printed in select before execution
	* @param string $query query to be executed
	* @param float $start start time of the query
	*/
	function selectQuery(string $query, float $start, bool $failed = false): string {
		$return = "</p>\n"; // required for IE9 inline edit
		if (!$failed && ($warnings = driver()->warnings())) {
			$id = "warnings";
			$return = ", <a href='#$id'>" . lang(44) . "</a>" . script("qsl('a').onclick = partial(toggle, '$id');", "")
				. "$return<div id='$id' class='hidden'>\n$warnings</div>\n"
			;
		}
		return "<p><code class='jush-" . JUSH . "'>" . h(str_replace("\n", " ", $query)) . "</code> <span class='time'>(" . format_time($start) . ")</span>"
			. (support("sql") ? " <a href='" . h(ME) . "sql=" . urlencode($query) . "'>" . lang(10) . "</a>" : "")
			. $return
		;
	}

	/** Query printed in SQL command before execution
	* @param string $query query to be executed
	* @return string escaped query to be printed
	*/
	function sqlCommandQuery(string $query): string {
		return shorten_utf8(trim($query), 1000);
	}

	/** Print HTML code just before the Execute button in SQL command */
	function sqlPrintAfter(): void {
	}

	/** Description of a row in a table
	* @return string SQL expression, empty string for no description
	*/
	function rowDescription(string $table): string {
		return "";
	}

	/** Get descriptions of selected data
	* @param list<string[]> $rows all data to print
	* @param list<ForeignKey>[] $foreignKeys
	* @return list<string[]>
	*/
	function rowDescriptions(array $rows, array $foreignKeys): array {
		return $rows;
	}

	/** Get a link to use in select table
	* @param string $val raw value of the field
	* @param Field $field
	* @return string|void null to create the default link
	*/
	function selectLink(?string $val, array $field) {
	}

	/** Value printed in select table
	* @param ?string $val HTML-escaped value to print
	* @param ?string $link link to foreign key
	* @param Field $field
	* @param string $original original value before applying editVal() and escaping
	*/
	function selectVal(?string $val, ?string $link, array $field, ?string $original): string {
		$return = ($val === null ? "<i>NULL</i>"
			: (preg_match("~char|binary|boolean~", $field["type"]) && !preg_match("~var~", $field["type"]) ? "<code>$val</code>"
			: (preg_match('~json~', $field["type"]) ? "<code class='jush-js'>$val</code>"
			: $val)
		));
		if (is_blob($field) && !is_utf8($val)) {
			$return = "<i>" . lang(45, strlen($original)) . "</i>";
		}
		return ($link ? "<a href='" . h($link) . "'" . (is_url($link) ? target_blank() : "") . ">$return</a>" : $return);
	}

	/** Value conversion used in select and edit
	* @param Field $field
	*/
	function editVal(?string $val, array $field): ?string {
		return $val;
	}

	/** Get configuration options for AdminerConfig
	* @return string[] key is config description, value is HTML
	*/
	function config(): array {
		return array();
	}

	/** Print table structure in tabular format
	* @param Field[] $fields
	* @param TableStatus $tableStatus
	*/
	function tableStructurePrint(array $fields, ?array $tableStatus = null): void {
		echo "<div class='scrollable'>\n";
		echo "<table class='nowrap odds'>\n";
		echo "<thead><tr><th>" . lang(46) . "<td>" . lang(47) . (support("comment") ? "<td>" . lang(48) : "") . "</thead>\n";
		$structured_types = driver()->structuredTypes();
		foreach ($fields as $field) {
			echo "<tr><th>" . h($field["field"]);
			$type = h($field["full_type"]);
			$collation = h($field["collation"]);
			echo "<td><span title='$collation'>"
				. (in_array($type, (array) $structured_types[lang(6)])
					? "<a href='" . h(ME . 'type=' . urlencode($type)) . "'>$type</a>"
					: $type . ($collation && isset($tableStatus["Collation"]) && $collation != $tableStatus["Collation"] ? " $collation" : ""))
				. "</span>"
			;
			echo ($field["null"] ? " <i>NULL</i>" : "");
			echo ($field["auto_increment"] ? " <i>" . lang(49) . "</i>" : "");
			$default = h($field["default"]);
			echo (isset($field["default"]) ? " <span title='" . lang(50) . "'>[<b>" . ($field["generated"] ? "<code class='jush-" . JUSH . "'>$default</code>" : $default) . "</b>]</span>" : "");
			echo (support("comment") ? "<td>" . h($field["comment"]) : "");
			echo "\n";
		}
		echo "</table>\n";
		echo "</div>\n";
	}

	/** Print list of indexes on table in tabular format
	* @param Index[] $indexes
	* @param TableStatus $tableStatus
	*/
	function tableIndexesPrint(array $indexes, array $tableStatus): void {
		$partial = false;
		foreach ($indexes as $name => $index) {
			$partial |= !!$index["partial"];
		}
		echo "<table>\n";
		$default_algorithm = first(driver()->indexAlgorithms($tableStatus));
		foreach ($indexes as $name => $index) {
			ksort($index["columns"]); // enforce correct columns order
			$print = array();
			foreach ($index["columns"] as $key => $val) {
				$print[] = "<i>" . h($val) . "</i>"
					. ($index["lengths"][$key] ? "(" . $index["lengths"][$key] . ")" : "")
					. ($index["descs"][$key] ? " DESC" : "")
				;
			}

			echo "<tr title='" . h($name) . "'>";
			echo "<th>$index[type]" . ($default_algorithm && $index['algorithm'] != $default_algorithm ? " ($index[algorithm])" : "");
			echo "<td>" . implode(", ", $print);
			if ($partial) {
				echo "<td>" . ($index['partial'] ? "<code class='jush-" . JUSH . "'>WHERE " . h($index['partial']) : "");
			}
			echo "\n";
		}
		echo "</table>\n";
	}

	/** Print columns box in select
	* @param list<string> $select result of selectColumnsProcess()[0]
	* @param string[] $columns selectable columns
	*/
	function selectColumnsPrint(array $select, array $columns): void {
		print_fieldset("select", lang(51), $select);
		$i = 0;
		$select[""] = array();
		foreach ($select as $key => $val) {
			$val = idx($_GET["columns"], $key, array());
			$column = select_input(
				" name='columns[$i][col]'",
				$columns,
				$val["col"],
				($key !== "" ? "selectFieldChange" : "selectAddRow")
			);
			echo "<div>" . (driver()->functions || driver()->grouping ? html_select("columns[$i][fun]", array(-1 => "") + array_filter(array(lang(52) => driver()->functions, lang(53) => driver()->grouping)), $val["fun"])
				. on_help("event.target.value && event.target.value.replace(/ |\$/, '(') + ')'", 1)
				. script("qsl('select').onchange = function () { helpClose();" . ($key !== "" ? "" : " qsl('select, input', this.parentNode).onchange();") . " };", "")
				. "($column)" : $column) . "</div>\n";
			$i++;
		}
		echo "</div></fieldset>\n";
	}

	/** Print search box in select
	* @param list<string> $where result of selectSearchProcess()
	* @param string[] $columns selectable columns
	* @param Index[] $indexes
	*/
	function selectSearchPrint(array $where, array $columns, array $indexes): void {
		print_fieldset("search", lang(54), $where);
		foreach ($indexes as $i => $index) {
			if ($index["type"] == "FULLTEXT") {
				echo "<div>(<i>" . implode("</i>, <i>", array_map('Adminer\h', $index["columns"])) . "</i>) AGAINST";
				echo " <input type='search' name='fulltext[$i]' value='" . h(idx($_GET["fulltext"], $i)) . "'>";
				echo script("qsl('input').oninput = selectFieldChange;", "");
				echo checkbox("boolean[$i]", 1, isset($_GET["boolean"][$i]), "BOOL");
				echo "</div>\n";
			}
		}
		$change_next = "this.parentNode.firstChild.onchange();";
		foreach (array_merge((array) $_GET["where"], array(array())) as $i => $val) {
			if (!$val || ("$val[col]$val[val]" != "" && in_array($val["op"], adminer()->operators()))) {
				echo "<div>" . select_input(
					" name='where[$i][col]'",
					$columns,
					$val["col"],
					($val ? "selectFieldChange" : "selectAddRow"),
					"(" . lang(55) . ")"
				);
				echo html_select("where[$i][op]", adminer()->operators(), $val["op"], $change_next);
				echo "<input type='search' name='where[$i][val]' value='" . h($val["val"]) . "'>";
				echo script("mixin(qsl('input'), {oninput: function () { $change_next }, onkeydown: selectSearchKeydown, onsearch: selectSearchSearch});", "");
				echo "</div>\n";
			}
		}
		echo "</div></fieldset>\n";
	}

	/** Print order box in select
	* @param list<string> $order result of selectOrderProcess()
	* @param string[] $columns selectable columns
	* @param Index[] $indexes
	*/
	function selectOrderPrint(array $order, array $columns, array $indexes): void {
		print_fieldset("sort", lang(56), $order);
		$i = 0;
		foreach ((array) $_GET["order"] as $key => $val) {
			if ($val != "") {
				echo "<div>" . select_input(" name='order[$i]'", $columns, $val, "selectFieldChange");
				echo checkbox("desc[$i]", 1, isset($_GET["desc"][$key]), lang(57)) . "</div>\n";
				$i++;
			}
		}
		echo "<div>" . select_input(" name='order[$i]'", $columns, "", "selectAddRow");
		echo checkbox("desc[$i]", 1, false, lang(57)) . "</div>\n";
		echo "</div></fieldset>\n";
	}

	/** Print limit box in select */
	function selectLimitPrint(int $limit): void {
		echo "<fieldset><legend>" . lang(58) . "</legend><div>"; // <div> for easy styling
		echo "<input type='number' name='limit' class='size' value='" . intval($limit) . "'>";
		echo script("qsl('input').oninput = selectFieldChange;", "");
		echo "</div></fieldset>\n";
	}

	/** Print text length box in select
	* @param numeric-string $text_length result of selectLengthProcess()
	*/
	function selectLengthPrint(string $text_length): void {
		if ($text_length !== null) {
			echo "<fieldset><legend>" . lang(59) . "</legend><div>";
			echo "<input type='number' name='text_length' class='size' value='" . h($text_length) . "'>";
			echo "</div></fieldset>\n";
		}
	}

	/** Print action box in select
	* @param Index[] $indexes
	*/
	function selectActionPrint(array $indexes): void {
		echo "<fieldset><legend>" . lang(60) . "</legend><div>";
		echo "<input type='submit' value='" . lang(51) . "'>";
		echo " <span id='noindex' title='" . lang(61) . "'></span>";
		echo "<script" . nonce() . ">\n";
		echo "const indexColumns = ";
		$columns = array();
		foreach ($indexes as $index) {
			$current_key = reset($index["columns"]);
			if ($index["type"] != "FULLTEXT" && $current_key) {
				$columns[$current_key] = 1;
			}
		}
		$columns[""] = 1;
		foreach ($columns as $key => $val) {
			json_row($key);
		}
		echo ";\n";
		echo "selectFieldChange.call(qs('#form')['select']);\n";
		echo "</script>\n";
		echo "</div></fieldset>\n";
	}

	/** Print command box in select
	* @return bool whether to print default commands
	*/
	function selectCommandPrint(): bool {
		return !information_schema(DB);
	}

	/** Print import box in select
	* @return bool whether to print default import
	*/
	function selectImportPrint(): bool {
		return !information_schema(DB);
	}

	/** Print extra text in the end of a select form
	* @param string[] $emailFields fields holding e-mails
	* @param string[] $columns selectable columns
	*/
	function selectEmailPrint(array $emailFields, array $columns): void {
	}

	/** Process columns box in select
	* @param string[] $columns selectable columns
	* @param Index[] $indexes
	* @return list<list<string>> [[select_expressions], [group_expressions]]
	*/
	function selectColumnsProcess(array $columns, array $indexes): array {
		$select = array(); // select expressions, empty for *
		$group = array(); // expressions without aggregation - will be used for GROUP BY if an aggregation function is used
		foreach ((array) $_GET["columns"] as $key => $val) {
			if ($val["fun"] == "count" || ($val["col"] != "" && (!$val["fun"] || in_array($val["fun"], driver()->functions) || in_array($val["fun"], driver()->grouping)))) {
				$select[$key] = apply_sql_function($val["fun"], ($val["col"] != "" ? idf_escape($val["col"]) : "*"));
				if (!in_array($val["fun"], driver()->grouping)) {
					$group[] = $select[$key];
				}
			}
		}
		return array($select, $group);
	}

	/** Process search box in select
	* @param Field[] $fields
	* @param Index[] $indexes
	* @return list<string> expressions to join by AND
	*/
	function selectSearchProcess(array $fields, array $indexes): array {
		$return = array();
		foreach ($indexes as $i => $index) {
			if ($index["type"] == "FULLTEXT" && idx($_GET["fulltext"], $i) != "") {
				$return[] = "MATCH (" . implode(", ", array_map('Adminer\idf_escape', $index["columns"])) . ") AGAINST (" . q($_GET["fulltext"][$i]) . (isset($_GET["boolean"][$i]) ? " IN BOOLEAN MODE" : "") . ")";
			}
		}
		foreach ((array) $_GET["where"] as $key => $val) {
			$col = $val["col"];
			if ("$col$val[val]" != "" && in_array($val["op"], adminer()->operators())) {
				$conds = array();
				foreach (($col != "" ? array($col => $fields[$col]) : $fields) as $name => $field) {
					$prefix = "";
					$cond = " $val[op]";
					if (preg_match('~IN$~', $val["op"])) {
						$in = process_length($val["val"]);
						$cond .= " " . ($in != "" ? $in : "(NULL)");
					} elseif ($val["op"] == "SQL") {
						$cond = " $val[val]"; // SQL injection
					} elseif (preg_match('~^(I?LIKE) %%$~', $val["op"], $match)) {
						$cond = " $match[1] " . adminer()->processInput($field, "%$val[val]%");
					} elseif ($val["op"] == "FIND_IN_SET") {
						$prefix = "$val[op](" . q($val["val"]) . ", ";
						$cond = ")";
					} elseif (!preg_match('~NULL$~', $val["op"])) {
						$cond .= " " . adminer()->processInput($field, $val["val"]);
					}
					if ($col != "" || ( // find anywhere
						isset($field["privileges"]["where"])
						&& (preg_match('~^[-\d.' . (preg_match('~IN$~', $val["op"]) ? ',' : '') . ']+$~', $val["val"]) || !preg_match('~' . number_type() . '|bit~', $field["type"]))
						&& (!preg_match("~[\x80-\xFF]~", $val["val"]) || preg_match('~char|text|enum|set~', $field["type"]))
						&& (!preg_match('~date|timestamp~', $field["type"]) || preg_match('~^\d+-\d+-\d+~', $val["val"]))
					)) {
						$conds[] = $prefix . driver()->convertSearch(idf_escape($name), $val, $field) . $cond;
					}
				}
				$return[] =
					(count($conds) == 1 ? $conds[0] :
					($conds ? "(" . implode(" OR ", $conds) . ")" :
					"1 = 0"
				));
			}
		}
		return $return;
	}

	/** Process order box in select
	* @param Field[] $fields
	* @param Index[] $indexes
	* @return list<string> expressions to join by comma
	*/
	function selectOrderProcess(array $fields, array $indexes): array {
		$return = array();
		foreach ((array) $_GET["order"] as $key => $val) {
			if ($val != "") {
				$return[] = (preg_match('~^((COUNT\(DISTINCT |[A-Z0-9_]+\()(`(?:[^`]|``)+`|"(?:[^"]|"")+")\)|COUNT\(\*\))$~', $val) ? $val : idf_escape($val)) //! MS SQL uses []
					. (isset($_GET["desc"][$key]) ? " DESC" : "")
				;
			}
		}
		return $return;
	}

	/** Process limit box in select */
	function selectLimitProcess(): int {
		return (isset($_GET["limit"]) ? intval($_GET["limit"]) : 50);
	}

	/** Process length box in select
	* @return numeric-string number of characters to shorten texts, will be escaped, empty string means unlimited
	*/
	function selectLengthProcess(): string {
		return (isset($_GET["text_length"]) ? "$_GET[text_length]" : "100");
	}

	/** Process extras in select form
	* @param string[] $where AND conditions
	* @param list<ForeignKey>[] $foreignKeys
	* @return bool true if processed, false to process other parts of form
	*/
	function selectEmailProcess(array $where, array $foreignKeys): bool {
		return false;
	}

	/** Build SQL query used in select
	* @param list<string> $select result of selectColumnsProcess()[0]
	* @param list<string> $where result of selectSearchProcess()
	* @param list<string> $group result of selectColumnsProcess()[1]
	* @param list<string> $order result of selectOrderProcess()
	* @param int $limit result of selectLimitProcess()
	* @param int $page index of page starting at zero
	* @return string empty string to use default query
	*/
	function selectQueryBuild(array $select, array $where, array $group, array $order, int $limit, ?int $page): string {
		return "";
	}

	/** Query printed after execution in the message
	* @param string $query executed query
	* @param string $time elapsed time
	*/
	function messageQuery(string $query, string $time, bool $failed = false): string {
		restart_session();
		$history = &get_session("queries");
		if (!idx($history, $_GET["db"])) {
			$history[$_GET["db"]] = array();
		}
		if (strlen($query) > 1e6) {
			$query = preg_replace('~[\x80-\xFF]+$~', '', substr($query, 0, 1e6)) . "\nâ€¦"; // [\x80-\xFF] - valid UTF-8, \n - can end by one-line comment
		}
		$history[$_GET["db"]][] = array($query, time(), $time); // not DB - $_GET["db"] is changed in database.inc.php //! respect $_GET["ns"]
		$sql_id = "sql-" . count($history[$_GET["db"]]);
		$return = "<a href='#$sql_id' class='toggle'>" . lang(62) . "</a> <a href='' class='jsonly copy'>ğŸ—</a>\n";
		if (!$failed && ($warnings = driver()->warnings())) {
			$id = "warnings-" . count($history[$_GET["db"]]);
			$return = "<a href='#$id' class='toggle'>" . lang(44) . "</a>, $return<div id='$id' class='hidden'>\n$warnings</div>\n";
		}
		return " <span class='time'>" . @date("H:i:s") . "</span>" // @ - time zone may be not set
			. " $return<div id='$sql_id' class='hidden'><pre><code class='jush-" . JUSH . "'>" . shorten_utf8($query, 1000) . "</code></pre>"
			. ($time ? " <span class='time'>($time)</span>" : '')
			. (support("sql") ? '<p><a href="' . h(str_replace("db=" . urlencode(DB), "db=" . urlencode($_GET["db"]), ME) . 'sql=&history=' . (count($history[$_GET["db"]]) - 1)) . '">' . lang(10) . '</a>' : '')
			. '</div>'
		;
	}

	/** Print before edit form
	* @param Field[] $fields
	* @param mixed $row
	*/
	function editRowPrint(string $table, array $fields, $row, ?bool $update): void {
	}

	/** Functions displayed in edit form
	* @param Field|array{null:bool} $field
	* @return string[]
	*/
	function editFunctions(array $field): array {
		$return = ($field["null"] ? "NULL/" : "");
		$update = isset($_GET["select"]) || where($_GET);
		foreach (array(driver()->insertFunctions, driver()->editFunctions) as $key => $functions) {
			if (!$key || (!isset($_GET["call"]) && $update)) { // relative functions
				foreach ($functions as $pattern => $val) {
					if (!$pattern || preg_match("~$pattern~", $field["type"])) {
						$return .= "/$val";
					}
				}
			}
			if ($key && $functions && !preg_match('~set|bool~', $field["type"]) && !is_blob($field)) {
				$return .= "/SQL";
			}
		}
		if ($field["auto_increment"] && !$update) {
			$return = lang(49);
		}
		return explode("/", $return);
	}

	/** Get options to display edit field
	* @param ?string $table null in call.inc.php
	* @param Field $field
	* @param string $attrs attributes to use inside the tag
	* @param string|string[]|false|null $value false means original value
	* @return string custom input field or empty string for default
	*/
	function editInput(?string $table, array $field, string $attrs, $value): string {
		if ($field["type"] == "enum") {
			return (isset($_GET["select"]) ? "<label><input type='radio'$attrs value='orig' checked><i>" . lang(8) . "</i></label> " : "")
				. enum_input("radio", $attrs, $field, $value, "NULL")
			;
		}
		return "";
	}

	/** Get hint for edit field
	* @param ?string $table null in call.inc.php
	* @param Field $field
	*/
	function editHint(?string $table, array $field, ?string $value): string {
		return "";
	}

	/** Process sent input
	* @param Field $field
	* @return string expression to use in a query
	*/
	function processInput(array $field, string $value, ?string $function = ""): string {
		if ($function == "SQL") {
			return $value; // SQL injection
		}
		$name = $field["field"];
		$return = q($value);
		if (preg_match('~^(now|getdate|uuid)$~', $function)) {
			$return = "$function()";
		} elseif (preg_match('~^current_(date|timestamp)$~', $function)) {
			$return = $function;
		} elseif (preg_match('~^([+-]|\|\|)$~', $function)) {
			$return = idf_escape($name) . " $function $return";
		} elseif (preg_match('~^[+-] interval$~', $function)) {
			$return = idf_escape($name) . " $function " . (preg_match("~^(\\d+|'[0-9.: -]') [A-Z_]+\$~i", $value) && JUSH != "pgsql" ? $value : $return);
		} elseif (preg_match('~^(addtime|subtime|concat)$~', $function)) {
			$return = "$function(" . idf_escape($name) . ", $return)";
		} elseif (preg_match('~^(md5|sha1|password|encrypt)$~', $function)) {
			$return = "$function($return)";
		}
		return unconvert_field($field, $return);
	}

	/** Return export output options
	* @return string[]
	*/
	function dumpOutput(): array {
		$return = array('text' => lang(63), 'file' => lang(64));
		if (function_exists('gzencode')) {
			$return['gz'] = 'gzip';
		}
		return $return;
	}

	/** Return export format options
	* @return string[] empty to disable export
	*/
	function dumpFormat(): array {
		return (support("dump") ? array('sql' => 'SQL') : array()) + array('csv' => 'CSV,', 'csv;' => 'CSV;', 'tsv' => 'TSV');
	}

	/** Export database structure
	* @return void prints data
	*/
	function dumpDatabase(string $db): void {
	}

	/** Export table structure
	* @param int $is_view 0 table, 1 view, 2 temporary view table
	* @return void prints data
	*/
	function dumpTable(string $table, string $style, int $is_view = 0): void {
		if ($_POST["format"] != "sql") {
			echo "\xef\xbb\xbf"; // UTF-8 byte order mark
			if ($style) {
				dump_csv(array_keys(fields($table)));
			}
		} else {
			if ($is_view == 2) {
				$fields = array();
				foreach (fields($table) as $name => $field) {
					$fields[] = idf_escape($name) . " $field[full_type]";
				}
				$create = "CREATE TABLE " . table($table) . " (" . implode(", ", $fields) . ")";
			} else {
				$create = create_sql($table, $_POST["auto_increment"], $style);
			}
			set_utf8mb4($create);
			if ($style && $create) {
				if ($style == "DROP+CREATE" || $is_view == 1) {
					echo "DROP " . ($is_view == 2 ? "VIEW" : "TABLE") . " IF EXISTS " . table($table) . ";\n";
				}
				if ($is_view == 1) {
					$create = remove_definer($create);
				}
				echo "$create;\n\n";
			}
		}
	}

	/** Export table data
	* @return void prints data
	*/
	function dumpData(string $table, string $style, string $query): void {
		if ($style) {
			$max_packet = (JUSH == "sqlite" ? 0 : 1048576); // default, minimum is 1024
			$fields = array();
			$identity_insert = false;
			if ($_POST["format"] == "sql") {
				if ($style == "TRUNCATE+INSERT") {
					echo truncate_sql($table) . ";\n";
				}
				$fields = fields($table);
				if (JUSH == "mssql") {
					foreach ($fields as $field) {
						if ($field["auto_increment"]) {
							echo "SET IDENTITY_INSERT " . table($table) . " ON;\n";
							$identity_insert = true;
							break;
						}
					}
				}
			}
			$result = connection()->query($query, 1); // 1 - MYSQLI_USE_RESULT
			if ($result) {
				$insert = "";
				$buffer = "";
				$keys = array();
				$generated = array();
				$suffix = "";
				$fetch_function = ($table != '' ? 'fetch_assoc' : 'fetch_row');
				$count = 0;
				while ($row = $result->$fetch_function()) {
					if (!$keys) {
						$values = array();
						foreach ($row as $val) {
							$field = $result->fetch_field();
							if (idx($fields[$field->name], 'generated')) {
								$generated[$field->name] = true;
								continue;
							}
							$keys[] = $field->name;
							$key = idf_escape($field->name);
							$values[] = "$key = VALUES($key)";
						}
						$suffix = ($style == "INSERT+UPDATE" ? "\nON DUPLICATE KEY UPDATE " . implode(", ", $values) : "") . ";\n";
					}
					if ($_POST["format"] != "sql") {
						if ($style == "table") {
							dump_csv($keys);
							$style = "INSERT";
						}
						dump_csv($row);
					} else {
						if (!$insert) {
							$insert = "INSERT INTO " . table($table) . " (" . implode(", ", array_map('Adminer\idf_escape', $keys)) . ") VALUES";
						}
						foreach ($row as $key => $val) {
							if ($generated[$key]) {
								unset($row[$key]);
								continue;
							}
							$field = $fields[$key];
							$row[$key] = ($val !== null
								? unconvert_field($field, preg_match(number_type(), $field["type"]) && !preg_match('~\[~', $field["full_type"]) && is_numeric($val) ? $val : q(($val === false ? 0 : $val)))
								: "NULL"
							);
						}
						$s = ($max_packet ? "\n" : " ") . "(" . implode(",\t", $row) . ")";
						if (!$buffer) {
							$buffer = $insert . $s;
						} elseif (JUSH == 'mssql'
							? $count % 1000 != 0 // https://learn.microsoft.com/en-us/sql/t-sql/queries/table-value-constructor-transact-sql#limitations-and-restrictions
							: strlen($buffer) + 4 + strlen($s) + strlen($suffix) < $max_packet // 4 - length specification
						) {
							$buffer .= ",$s";
						} else {
							echo $buffer . $suffix;
							$buffer = $insert . $s;
						}
					}
					$count++;
				}
				if ($buffer) {
					echo $buffer . $suffix;
				}
			} elseif ($_POST["format"] == "sql") {
				echo "-- " . str_replace("\n", " ", connection()->error) . "\n";
			}
			if ($identity_insert) {
				echo "SET IDENTITY_INSERT " . table($table) . " OFF;\n";
			}
		}
	}

	/** Set export filename
	* @return string filename without extension
	*/
	function dumpFilename(string $identifier): string {
		return friendly_url($identifier != "" ? $identifier : (SERVER ?: "localhost"));
	}

	/** Send headers for export
	* @return string extension
	*/
	function dumpHeaders(string $identifier, bool $multi_table = false): string {
		$output = $_POST["output"];
		$ext = (preg_match('~sql~', $_POST["format"]) ? "sql" : ($multi_table ? "tar" : "csv")); // multiple CSV packed to TAR
		header("Content-Type: " .
			($output == "gz" ? "application/x-gzip" :
			($ext == "tar" ? "application/x-tar" :
			($ext == "sql" || $output != "file" ? "text/plain" : "text/csv") . "; charset=utf-8"
		)));
		if ($output == "gz") {
			ob_start(function ($string) {
				// ob_start() callback receives an optional parameter $phase but gzencode() accepts optional parameter $level
				return gzencode($string);
			}, 1e6);
		}
		return $ext;
	}

	/** Print text after export
	* @return void prints data
	*/
	function dumpFooter(): void {
		if ($_POST["format"] == "sql") {
			echo "-- " . gmdate("Y-m-d H:i:s e") . "\n";
		}
	}

	/** Set the path of the file for webserver load
	* @return string path of the sql dump file
	*/
	function importServerPath(): string {
		return "adminer.sql";
	}

	/** Print homepage
	* @return bool whether to print default homepage
	*/
	function homepage(): bool {
		echo '<p class="links">' . ($_GET["ns"] == "" && support("database") ? '<a href="' . h(ME) . 'database=">' . lang(65) . "</a>\n" : "");
		echo (support("scheme") ? "<a href='" . h(ME) . "scheme='>" . ($_GET["ns"] != "" ? lang(66) : lang(67)) . "</a>\n" : "");
		echo ($_GET["ns"] !== "" ? '<a href="' . h(ME) . 'schema=">' . lang(68) . "</a>\n" : "");
		echo (support("privileges") ? "<a href='" . h(ME) . "privileges='>" . lang(69) . "</a>\n" : "");
		if ($_GET["ns"] !== "") {
			echo (support("routine") ? "<a href='#routines'>" . lang(70) . "</a>\n" : "");
			echo (support("sequence") ? "<a href='#sequences'>" . lang(71) . "</a>\n" : "");
			echo (support("type") ? "<a href='#user-types'>" . lang(6) . "</a>\n" : "");
			echo (support("event") ? "<a href='#events'>" . lang(72) . "</a>\n" : "");
		}
		return true;
	}

	/** Print navigation after Adminer title
	* @param string $missing can be "auth" if there is no database connection, "db" if there is no database selected, "ns" with invalid schema
	*/
	function navigation(string $missing): void {
		echo "<h1>" . adminer()->name() . " <span class='version'>" . VERSION;
		$new_version = $_COOKIE["adminer_version"];
		echo " <a href='https://www.adminer.org/#download'" . target_blank() . " id='version'>" . (version_compare(VERSION, $new_version) < 0 ? h($new_version) : "") . "</a>";
		echo "</span></h1>\n";
		// this is matched by compile.php
		switch_lang();
		if ($missing == "auth") {
			$output = "";
			foreach ((array) $_SESSION["pwds"] as $vendor => $servers) {
				foreach ($servers as $server => $usernames) {
					$name = h(get_setting("vendor-$vendor-$server") ?: get_driver($vendor));
					foreach ($usernames as $username => $password) {
						if ($password !== null) {
							$dbs = $_SESSION["db"][$vendor][$server][$username];
							foreach (($dbs ? array_keys($dbs) : array("")) as $db) {
								$output .= "<li><a href='" . h(auth_url($vendor, $server, $username, $db)) . "'>($name) " . h("$username@" . ($server != "" ? adminer()->serverName($server) : "") . ($db != "" ? " - $db" : "")) . "</a>\n";
							}
						}
					}
				}
			}
			if ($output) {
				echo "<ul id='logins'>\n$output</ul>\n" . script("mixin(qs('#logins'), {onmouseover: menuOver, onmouseout: menuOut});");
			}
		} else {
			$tables = array();
			if ($_GET["ns"] !== "" && !$missing && DB != "") {
				connection()->select_db(DB);
				$tables = table_status('', true);
			}
			adminer()->syntaxHighlighting($tables);
			adminer()->databasesPrint($missing);
			$actions = array();
			if (DB == "" || !$missing) {
				if (support("sql")) {
					$actions[] = "<a href='" . h(ME) . "sql='" . bold(isset($_GET["sql"]) && !isset($_GET["import"])) . ">" . lang(62) . "</a>";
					$actions[] = "<a href='" . h(ME) . "import='" . bold(isset($_GET["import"])) . ">" . lang(73) . "</a>";
				}
				$actions[] = "<a href='" . h(ME) . "dump=" . urlencode(isset($_GET["table"]) ? $_GET["table"] : $_GET["select"]) . "' id='dump'" . bold(isset($_GET["dump"])) . ">" . lang(74) . "</a>";
			}
			$in_db = $_GET["ns"] !== "" && !$missing && DB != "";
			if ($in_db) {
				$actions[] = '<a href="' . h(ME) . 'create="' . bold($_GET["create"] === "") . ">" . lang(75) . "</a>";
			}
			echo ($actions ? "<p class='links'>\n" . implode("\n", $actions) . "\n" : "");
			if ($in_db) {
				if ($tables) {
					adminer()->tablesPrint($tables);
				} else {
					echo "<p class='message'>" . lang(9) . "</p>\n";
				}
			}
		}
	}

	/** Set up syntax highlight for code and <textarea>
	* @param TableStatus[] $tables
	*/
	function syntaxHighlighting(array $tables): void {
		// this is matched by compile.php
		echo script_src(preg_replace("~\\?.*~", "", ME) . "?file=jush.js&version=5.4.1-dev", true);
		if (support("sql")) {
			echo "<script" . nonce() . ">\n";
			if ($tables) {
				$links = array();
				foreach ($tables as $table => $type) {
					$links[] = preg_quote($table, '/');
				}
				echo "var jushLinks = { " . JUSH . ":";
				json_row(js_escape(ME) . (support("table") ? "table" : "select") . '=$&', '/\b(' . implode('|', $links) . ')\b/g', false);
				if (support('routine')) {
					foreach (routines() as $row) {
						json_row(js_escape(ME) . 'function=' . urlencode($row["SPECIFIC_NAME"]) . '&name=$&', '/\b' . preg_quote($row["ROUTINE_NAME"], '/') . '(?=["`]?\()/g', false);
					}
				}
				json_row('');
				echo "};\n";
				foreach (array("bac", "bra", "sqlite_quo", "mssql_bra") as $val) {
					echo "jushLinks.$val = jushLinks." . JUSH . ";\n";
				}
				if (isset($_GET["sql"]) || isset($_GET["trigger"]) || isset($_GET["check"])) {
					$tablesColumns = array_fill_keys(array_keys($tables), array());
					foreach (driver()->allFields() as $table => $fields) {
						foreach ($fields as $field) {
							$tablesColumns[$table][] = $field["field"];
						}
					}
					echo "addEventListener('DOMContentLoaded', () => { autocompleter = jush.autocompleteSql('" . idf_escape("") . "', " . json_encode($tablesColumns) . "); });\n";
				}
			}
			echo "</script>\n";
		}
		echo script("syntaxHighlighting('" . preg_replace('~^(\d\.?\d).*~s', '\1', connection()->server_info) . "', '" . connection()->flavor . "');");
	}

	/** Print databases list in menu */
	function databasesPrint(string $missing): void {
		$databases = adminer()->databases();
		if (DB && $databases && !in_array(DB, $databases)) {
			array_unshift($databases, DB);
		}
		echo "<form action=''>\n<p id='dbs'>\n";
		hidden_fields_get();
		$db_events = script("mixin(qsl('select'), {onmousedown: dbMouseDown, onchange: dbChange});");
		echo "<label title='" . lang(35) . "'>" . lang(76) . ": " . ($databases
			? html_select("db", array("" => "") + $databases, DB) . $db_events
			: "<input name='db' value='" . h(DB) . "' autocapitalize='off' size='19'>\n"
		) . "</label>";
		echo "<input type='submit' value='" . lang(20) . "'" . ($databases ? " class='hidden'" : "") . ">\n";
		if (support("scheme")) {
			if ($missing != "db" && DB != "" && connection()->select_db(DB)) {
				echo "<br><label>" . lang(77) . ": " . html_select("ns", array("" => "") + adminer()->schemas(), $_GET["ns"]) . "$db_events</label>";
				if ($_GET["ns"] != "") {
					set_schema($_GET["ns"]);
				}
			}
		}
		foreach (array("import", "sql", "schema", "dump", "privileges") as $val) {
			if (isset($_GET[$val])) {
				echo input_hidden($val);
				break;
			}
		}
		echo "</p></form>\n";
	}

	/** Print table list in menu
	* @param TableStatus[] $tables
	*/
	function tablesPrint(array $tables): void {
		echo "<ul id='tables'>" . script("mixin(qs('#tables'), {onmouseover: menuOver, onmouseout: menuOut});");
		foreach ($tables as $table => $status) {
			$table = "$table"; // do not highlight "0" as active everywhere
			$name = adminer()->tableName($status);
			if ($name != "" && !$status["partition"]) {
				echo '<li><a href="' . h(ME) . 'select=' . urlencode($table) . '"'
					. bold($_GET["select"] == $table || $_GET["edit"] == $table, "select")
					. " title='" . lang(39) . "'>" . lang(78) . "</a> "
				;
				echo (support("table") || support("indexes")
					? '<a href="' . h(ME) . 'table=' . urlencode($table) . '"'
						. bold(in_array($table, array($_GET["table"], $_GET["create"], $_GET["indexes"], $_GET["foreign"], $_GET["trigger"], $_GET["check"], $_GET["view"])), (is_view($status) ? "view" : "structure"))
						. " title='" . lang(40) . "'>$name</a>"
					: "<span>$name</span>"
				) . "\n";
			}
		}
		echo "</ul>\n";
	}

	/** Get process list
	* @return list<string[]> [$row]
	*/
	function processList(): array {
		return process_list();
	}

	/** Kill a process
	* @param numeric-string $id
	* @return Result|bool
	*/
	function killProcess(string $id) {
		return kill_process($id);
	}
}

?>
<?php
class Plugins {
	/** @var true[] */ private static array $append = array('dumpFormat' => true, 'dumpOutput' => true, 'editRowPrint' => true, 'editFunctions' => true, 'config' => true); // these hooks expect the value to be appended to the result

	/** @var list<object> @visibility protected(set) */ public array $plugins;
	/** @visibility protected(set) */ public string $error = ''; // HTML
	/** @var list<object>[] */ private array $hooks = array();

	/** Register plugins
	* @param ?list<object> $plugins object instances or null to autoload plugins from adminer-plugins/
	*/
	function __construct(?array $plugins) {
		if ($plugins === null) {
			$plugins = array();
			$basename = "adminer-plugins";
			if (is_dir($basename)) {
				foreach (glob("$basename/*.php") as $filename) {
					$include = include_once "./$filename";
				}
			}
			$help = " href='https://www.adminer.org/plugins/#use'" . target_blank();
			if (file_exists("$basename.php")) {
				$include = include_once "./$basename.php"; // example: return array(new AdminerLoginOtp($secret))
				if (is_array($include)) {
					foreach ($include as $plugin) {
						$plugins[get_class($plugin)] = $plugin;
					}
				} else {
					$this->error .= lang(79, "<b>$basename.php</b>", $help) . "<br>";
				}
			}
			foreach (get_declared_classes() as $class) {
				if (!$plugins[$class] && preg_match('~^Adminer\w~i', $class)) {
					// we need to use reflection because PHP 7.1 throws ArgumentCountError for missing arguments but older versions issue a warning
					$reflection = new \ReflectionClass($class);
					$constructor = $reflection->getConstructor();
					if ($constructor && $constructor->getNumberOfRequiredParameters()) {
						$this->error .= lang(80, $help, "<b>$class</b>", "<b>$basename.php</b>") . "<br>";
					} else {
						$plugins[$class] = new $class;
					}
				}
			}
		}
		$this->plugins = $plugins;

		$adminer = new Adminer;
		$plugins[] = $adminer;
		$reflection = new \ReflectionObject($adminer);
		foreach ($reflection->getMethods() as $method) {
			foreach ($plugins as $plugin) {
				$name = $method->getName();
				if (method_exists($plugin, $name)) {
					$this->hooks[$name][] = $plugin;
				}
			}
		}
	}

	/**
	* @param literal-string $name
	* @param mixed[] $params
	* @return mixed
	*/
	function __call(string $name, array $params) {
		$args = array();
		foreach ($params as $key => $val) {
			// some plugins accept params by reference - we don't need to propagate it outside, just to the other plugins
			$args[] = &$params[$key];
		}
		$return = null;
		foreach ($this->hooks[$name] as $plugin) {
			$value = call_user_func_array(array($plugin, $name), $args);
			if ($value !== null) {
				if (!self::$append[$name]) { // non-null value from non-appending method short-circuits the other plugins
					return $value;
				}
				$return = $value + (array) $return;
			}
		}
		return $return;
	}
}

?>
<?php
// the overridable methods don't use return type declarations so that plugins can be compatible with PHP 5
abstract class Plugin {
	/** @var array<literal-string, string|list<string>>[] */ protected $translations = array(); // key is language code

	/** Get plain text plugin description; empty string means to use the first line of class doc-comment
	* @return string
	*/
	function description() {
		return $this->lang('');
	}

	/** Get URL of plugin screenshot
	* @return string
	*/
	function screenshot() {
		return "";
	}

	/** Translate a string from $this->translations; Adminer\lang() doesn't work for single language versions
	* @param literal-string $idf
	* @param float|string $number
	*/
	protected function lang(string $idf, $number = null): string {
		$args = func_get_args();
		$args[0] = idx($this->translations[LANG], $idf) ?: $idf;
		return call_user_func_array('Adminer\lang_format', $args);
	}
}


Adminer::$instance =
	(function_exists('adminer_object') ? adminer_object() :
	(is_dir("adminer-plugins") || file_exists("adminer-plugins.php") ? new Plugins(null) :
	new Adminer
));

// this is matched by compile.php
?>
<?php
SqlDriver::$drivers = array("server" => "MySQL / MariaDB") + SqlDriver::$drivers;

if (!defined('Adminer\DRIVER')) {
	define('Adminer\DRIVER', "server"); // server - backwards compatibility

	// MySQLi supports everything, MySQL doesn't support multiple result sets, PDO_MySQL doesn't support orgtable
	if (extension_loaded("mysqli") && $_GET["ext"] != "pdo") {
		class Db extends \MySQLi {
			/** @var Db */ static $instance;
			public $extension = "MySQLi", $flavor = '';

			function __construct() {
				parent::init();
			}

			function attach(string $server, string $username, string $password): string {
				mysqli_report(MYSQLI_REPORT_OFF); // stays between requests, not required since PHP 5.3.4
				list($host, $port) = host_port($server);
				$ssl = adminer()->connectSsl();
				if ($ssl) {
					$this->ssl_set($ssl['key'], $ssl['cert'], $ssl['ca'], '', '');
				}
				$return = @$this->real_connect(
					($server != "" ? $host : ini_get("mysqli.default_host")),
					($server . $username != "" ? $username : ini_get("mysqli.default_user")),
					($server . $username . $password != "" ? $password : ini_get("mysqli.default_pw")),
					null,
					(is_numeric($port) ? intval($port) : ini_get("mysqli.default_port")),
					(is_numeric($port) ? null : $port),
					($ssl ? ($ssl['verify'] !== false ? 2048 : 64) : 0) // 2048 - MYSQLI_CLIENT_SSL, 64 - MYSQLI_CLIENT_SSL_DONT_VERIFY_SERVER_CERT (not available before PHP 5.6.16)
				);
				$this->options(MYSQLI_OPT_LOCAL_INFILE, 0);
				return ($return ? '' : $this->error);
			}

			function set_charset($charset) {
				if (parent::set_charset($charset)) {
					return true;
				}
				// the client library may not support utf8mb4
				parent::set_charset('utf8');
				return $this->query("SET NAMES $charset");
			}

			function next_result() {
				return self::more_results() && parent::next_result(); // triggers E_STRICT on PHP < 7.4 otherwise
			}

			function quote(string $string): string {
				return "'" . $this->escape_string($string) . "'";
			}
		}

	} elseif (extension_loaded("mysql") && !((ini_bool("sql.safe_mode") || ini_bool("mysql.allow_local_infile")) && extension_loaded("pdo_mysql"))) {
		class Db extends SqlDb {
			/** @var resource */ private $link;

			function attach(string $server, string $username, string $password): string {
				if (ini_bool("mysql.allow_local_infile")) {
					return lang(81, "'mysql.allow_local_infile'", "MySQLi", "PDO_MySQL");
				}
				$this->link = @mysql_connect(
					($server != "" ? $server : ini_get("mysql.default_host")),
					($server . $username != "" ? $username : ini_get("mysql.default_user")),
					($server . $username . $password != "" ? $password : ini_get("mysql.default_password")),
					true,
					131072 // CLIENT_MULTI_RESULTS for CALL
				);
				if (!$this->link) {
					return mysql_error();
				}
				$this->server_info = mysql_get_server_info($this->link);
				return '';
			}

			/** Set the client character set */
			function set_charset(string $charset): bool {
				if (function_exists('mysql_set_charset')) {
					if (mysql_set_charset($charset, $this->link)) {
						return true;
					}
					// the client library may not support utf8mb4
					mysql_set_charset('utf8', $this->link);
				}
				return $this->query("SET NAMES $charset");
			}

			function quote(string $string): string {
				return "'" . mysql_real_escape_string($string, $this->link) . "'";
			}

			function select_db(string $database) {
				return mysql_select_db($database, $this->link);
			}

			function query(string $query, bool $unbuffered = false) {
				$result = @($unbuffered ? mysql_unbuffered_query($query, $this->link) : mysql_query($query, $this->link)); // @ - mute mysql.trace_mode
				$this->error = "";
				if (!$result) {
					$this->errno = mysql_errno($this->link);
					$this->error = mysql_error($this->link);
					return false;
				}
				if ($result === true) {
					$this->affected_rows = mysql_affected_rows($this->link);
					$this->info = mysql_info($this->link);
					return true;
				}
				return new Result($result);
			}
		}

		class Result {
			public $num_rows; // number of rows in the result
			/** @var resource */ private $result;
			private int $offset = 0;

			/** @param resource $result */
			function __construct($result) {
				$this->result = $result;
				$this->num_rows = mysql_num_rows($result);
			}

			/** Fetch next row as associative array
			* @return array<?string>|false
			*/
			function fetch_assoc() {
				return mysql_fetch_assoc($this->result);
			}

			/** Fetch next row as numbered array
			* @return list<?string>|false
			*/
			function fetch_row() {
				return mysql_fetch_row($this->result);
			}

			/** Fetch next field
			* @return \stdClass properties: name, type (0 number, 15 varchar, 254 char), charsetnr (63 binary); optionally: table, orgtable, orgname
			*/
			function fetch_field(): \stdClass {
				$return = mysql_fetch_field($this->result, $this->offset++); // offset required under certain conditions
				$return->orgtable = $return->table;
				$return->charsetnr = ($return->blob ? 63 : 0);
				return $return;
			}

			/** Free result set */
			function __destruct() {
				mysql_free_result($this->result);
			}
		}

	} elseif (extension_loaded("pdo_mysql")) {
		class Db extends PdoDb {
			public $extension = "PDO_MySQL";

			function attach(string $server, string $username, string $password): string {
				$options = array(\PDO::MYSQL_ATTR_LOCAL_INFILE => false);
				$ssl = adminer()->connectSsl();
				if ($ssl) {
					if ($ssl['key']) {
						$options[\PDO::MYSQL_ATTR_SSL_KEY] = $ssl['key'];
					}
					if ($ssl['cert']) {
						$options[\PDO::MYSQL_ATTR_SSL_CERT] = $ssl['cert'];
					}
					if ($ssl['ca']) {
						$options[\PDO::MYSQL_ATTR_SSL_CA] = $ssl['ca'];
					}
					if (isset($ssl['verify'])) {
						$options[\PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT] = $ssl['verify'];
					}
				}
				list($host, $port) = host_port($server);
				return $this->dsn(
					"mysql:charset=utf8;host=$host" . ($port ? (is_numeric($port) ? ";port=" : ";unix_socket=") . $port : ""),
					$username,
					$password,
					$options
				);
			}

			function set_charset($charset) {
				return $this->query("SET NAMES $charset"); // charset in DSN is ignored before PHP 5.3.6
			}

			function select_db(string $database) {
				// database selection is separated from the connection so dbname in DSN can't be used
				return $this->query("USE " . idf_escape($database));
			}

			function query(string $query, bool $unbuffered = false) {
				$this->pdo->setAttribute(\PDO::MYSQL_ATTR_USE_BUFFERED_QUERY, !$unbuffered);
				return parent::query($query, $unbuffered);
			}
		}

	}



	class Driver extends SqlDriver {
		static $extensions = array("MySQLi", "MySQL", "PDO_MySQL");
		static $jush = "sql"; // JUSH identifier

		public $unsigned = array("unsigned", "zerofill", "unsigned zerofill");
		public $operators = array("=", "<", ">", "<=", ">=", "!=", "LIKE", "LIKE %%", "REGEXP", "IN", "FIND_IN_SET", "IS NULL", "NOT LIKE", "NOT REGEXP", "NOT IN", "IS NOT NULL", "SQL");
		public $functions = array("char_length", "date", "from_unixtime", "lower", "round", "floor", "ceil", "sec_to_time", "time_to_sec", "upper");
		public $grouping = array("avg", "count", "count distinct", "group_concat", "max", "min", "sum");

		static function connect(string $server, string $username, string $password) {
			$connection = parent::connect($server, $username, $password);
			if (is_string($connection)) {
				if (function_exists('iconv') && !is_utf8($connection) && strlen($s = iconv("windows-1250", "utf-8", $connection)) > strlen($connection)) { // windows-1250 - most common Windows encoding
					$connection = $s;
				}
				return $connection;
			}
			$connection->set_charset(charset($connection));
			$connection->query("SET sql_quote_show_create = 1, autocommit = 1");
			$connection->flavor = (preg_match('~MariaDB~', $connection->server_info) ? 'maria' : 'mysql');
			add_driver(DRIVER, ($connection->flavor == 'maria' ? "MariaDB" : "MySQL"));
			return $connection;
		}

		function __construct(Db $connection) {
			parent::__construct($connection);
			$this->types = array(
				lang(25) => array("tinyint" => 3, "smallint" => 5, "mediumint" => 8, "int" => 10, "bigint" => 20, "decimal" => 66, "float" => 12, "double" => 21),
				lang(26) => array("date" => 10, "datetime" => 19, "timestamp" => 19, "time" => 10, "year" => 4),
				lang(27) => array("char" => 255, "varchar" => 65535, "tinytext" => 255, "text" => 65535, "mediumtext" => 16777215, "longtext" => 4294967295),
				lang(82) => array("enum" => 65535, "set" => 64),
				lang(28) => array("bit" => 20, "binary" => 255, "varbinary" => 65535, "tinyblob" => 255, "blob" => 65535, "mediumblob" => 16777215, "longblob" => 4294967295),
				lang(30) => array("geometry" => 0, "point" => 0, "linestring" => 0, "polygon" => 0, "multipoint" => 0, "multilinestring" => 0, "multipolygon" => 0, "geometrycollection" => 0),
			);
			$this->insertFunctions = array(
				"char" => "md5/sha1/password/encrypt/uuid",
				"binary" => "md5/sha1",
				"date|time" => "now",
			);
			$this->editFunctions = array(
				number_type() => "+/-",
				"date" => "+ interval/- interval",
				"time" => "addtime/subtime",
				"char|text" => "concat",
			);
			if (min_version('5.7.8', 10.2, $connection)) {
				$this->types[lang(27)]["json"] = 4294967295;
			}
			if (min_version('', 10.7, $connection)) {
				$this->types[lang(27)]["uuid"] = 128;
				$this->insertFunctions['uuid'] = 'uuid';
			}
			if (min_version(9, '', $connection)) {
				$this->types[lang(25)]["vector"] = 16383;
				$this->insertFunctions['vector'] = 'string_to_vector';
			}
			if (min_version(5.1, '', $connection)) {
				$this->partitionBy = array("HASH", "LINEAR HASH", "KEY", "LINEAR KEY", "RANGE", "LIST");
			}
			if (min_version(5.7, 10.2, $connection)) {
				$this->generated = array("STORED", "VIRTUAL");
			}
		}

		function unconvertFunction(array $field) {
			return (preg_match("~binary~", $field["type"]) ? "<code class='jush-sql'>UNHEX</code>"
				: ($field["type"] == "bit" ? doc_link(array('sql' => 'bit-value-literals.html'), "<code>b''</code>")
				: (preg_match("~geometry|point|linestring|polygon~", $field["type"]) ? "<code class='jush-sql'>GeomFromText</code>"
				: "")));
		}

		function insert(string $table, array $set) {
			return ($set ? parent::insert($table, $set) : queries("INSERT INTO " . table($table) . " ()\nVALUES ()"));
		}

		function insertUpdate(string $table, array $rows, array $primary) {
			$columns = array_keys(reset($rows));
			$prefix = "INSERT INTO " . table($table) . " (" . implode(", ", $columns) . ") VALUES\n";
			$values = array();
			foreach ($columns as $key) {
				$values[$key] = "$key = VALUES($key)";
			}
			$suffix = "\nON DUPLICATE KEY UPDATE " . implode(", ", $values);
			$values = array();
			$length = 0;
			foreach ($rows as $set) {
				$value = "(" . implode(", ", $set) . ")";
				if ($values && (strlen($prefix) + $length + strlen($value) + strlen($suffix) > 1e6)) { // 1e6 - default max_allowed_packet
					if (!queries($prefix . implode(",\n", $values) . $suffix)) {
						return false;
					}
					$values = array();
					$length = 0;
				}
				$values[] = $value;
				$length += strlen($value) + 2; // 2 - strlen(",\n")
			}
			return queries($prefix . implode(",\n", $values) . $suffix);
		}

		function slowQuery(string $query, int $timeout) {
			if (min_version('5.7.8', '10.1.2')) {
				if ($this->conn->flavor == 'maria') {
					return "SET STATEMENT max_statement_time=$timeout FOR $query";
				} elseif (preg_match('~^(SELECT\b)(.+)~is', $query, $match)) {
					return "$match[1] /*+ MAX_EXECUTION_TIME(" . ($timeout * 1000) . ") */ $match[2]";
				}
			}
		}

		function convertSearch(string $idf, array $val, array $field): string {
			return (preg_match('~char|text|enum|set~', $field["type"]) && !preg_match("~^utf8~", $field["collation"]) && preg_match('~[\x80-\xFF]~', $val['val'])
				? "CONVERT($idf USING " . charset($this->conn) . ")"
				: $idf
			);
		}

		function warnings() {
			$result = $this->conn->query("SHOW WARNINGS");
			if ($result && $result->num_rows) {
				ob_start();
				print_select_result($result); // print_select_result() usually needs to print a big table progressively
				return ob_get_clean();
			}
		}

		function tableHelp(string $name, bool $is_view = false) {
			$maria = ($this->conn->flavor == 'maria');
			if (information_schema(DB)) {
				return strtolower("information-schema-" . ($maria ? "$name-table/" : str_replace("_", "-", $name) . "-table.html"));
			}
			if (DB == "mysql") {
				return ($maria ? "mysql$name-table/" : "system-schema.html"); //! more precise link
			}
		}

		function partitionsInfo(string $table): array {
			$from = "FROM information_schema.PARTITIONS WHERE TABLE_SCHEMA = " . q(DB) . " AND TABLE_NAME = " . q($table);
			$result = $this->conn->query("SELECT PARTITION_METHOD, PARTITION_EXPRESSION, PARTITION_ORDINAL_POSITION $from ORDER BY PARTITION_ORDINAL_POSITION DESC LIMIT 1");
			$return = array();
			list($return["partition_by"], $return["partition"], $return["partitions"]) = $result->fetch_row();
			$partitions = get_key_vals("SELECT PARTITION_NAME, PARTITION_DESCRIPTION $from AND PARTITION_NAME != '' ORDER BY PARTITION_ORDINAL_POSITION");
			$return["partition_names"] = array_keys($partitions);
			$return["partition_values"] = array_values($partitions);
			return $return;
		}

		function hasCStyleEscapes(): bool {
			static $c_style;
			if ($c_style === null) {
				$sql_mode = get_val("SHOW VARIABLES LIKE 'sql_mode'", 1, $this->conn);
				$c_style = (strpos($sql_mode, 'NO_BACKSLASH_ESCAPES') === false);
			}
			return $c_style;
		}

		function engines(): array {
			$return = array();
			foreach (get_rows("SHOW ENGINES") as $row) {
				if (preg_match("~YES|DEFAULT~", $row["Support"])) {
					$return[] = $row["Engine"];
				}
			}
			return $return;
		}

		function indexAlgorithms(array $tableStatus): array {
			return (preg_match('~^(MEMORY|NDB)$~', $tableStatus["Engine"]) ? array("HASH", "BTREE") : array());
		}
	}



	/** Escape database identifier */
	function idf_escape(string $idf): string {
		return "`" . str_replace("`", "``", $idf) . "`";
	}

	/** Get escaped table name */
	function table(string $idf): string {
		return idf_escape($idf);
	}

	/** Get cached list of databases
	* @return list<string>
	*/
	function get_databases(bool $flush): array {
		// SHOW DATABASES can take a very long time so it is cached
		$return = get_session("dbs");
		if ($return === null) {
			$query = "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA ORDER BY SCHEMA_NAME"; // SHOW DATABASES can be disabled by skip_show_database
			$return = ($flush ? slow_query($query) : get_vals($query));
			restart_session();
			set_session("dbs", $return);
			stop_session();
		}
		return $return;
	}

	/** Formulate SQL query with limit
	* @param string $query everything after SELECT
	* @param string $where including WHERE
	*/
	function limit(string $query, string $where, int $limit, int $offset = 0, string $separator = " "): string {
		return " $query$where" . ($limit ? $separator . "LIMIT $limit" . ($offset ? " OFFSET $offset" : "") : "");
	}

	/** Formulate SQL modification query with limit 1
	* @param string $query everything after UPDATE or DELETE
	*/
	function limit1(string $table, string $query, string $where, string $separator = "\n"): string {
		return limit($query, $where, 1, 0, $separator);
	}

	/** Get database collation
	* @param string[][] $collations result of collations()
	*/
	function db_collation(string $db, array $collations): ?string {
		$return = null;
		$create = get_val("SHOW CREATE DATABASE " . idf_escape($db), 1);
		if (preg_match('~ COLLATE ([^ ]+)~', $create, $match)) {
			$return = $match[1];
		} elseif (preg_match('~ CHARACTER SET ([^ ]+)~', $create, $match)) {
			// default collation
			$return = $collations[$match[1]][-1];
		}
		return $return;
	}

	/** Get logged user */
	function logged_user(): string {
		return get_val("SELECT USER()");
	}

	/** Get tables list
	* @return string[] [$name => $type]
	*/
	function tables_list(): array {
		return get_key_vals("SELECT TABLE_NAME, TABLE_TYPE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() ORDER BY TABLE_NAME");
	}

	/** Count tables in all databases
	* @param list<string> $databases
	* @return int[] [$db => $tables]
	*/
	function count_tables(array $databases): array {
		$return = array();
		foreach ($databases as $db) {
			$return[$db] = count(get_vals("SHOW TABLES IN " . idf_escape($db)));
		}
		return $return;
	}

	/** Get table status
	* @param bool $fast return only "Name", "Engine" and "Comment" fields
	* @return array<string, TableStatus>
	*/
	function table_status(string $name = "", bool $fast = false): array {
		$return = array();
		foreach (
			get_rows(
				$fast
				? "SELECT TABLE_NAME AS Name, ENGINE AS Engine, TABLE_COMMENT AS Comment FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() " . ($name != "" ? "AND TABLE_NAME = " . q($name) : "ORDER BY Name")
				: "SHOW TABLE STATUS" . ($name != "" ? " LIKE " . q(addcslashes($name, "%_\\")) : "")
			) as $row
		) {
			if ($row["Engine"] == "InnoDB") {
				// ignore internal comment, unnecessary since MySQL 5.1.21
				$row["Comment"] = preg_replace('~(?:(.+); )?InnoDB free: .*~', '\1', $row["Comment"]);
			}
			if (!isset($row["Engine"])) {
				$row["Comment"] = "";
			}
			if ($name != "") {
				// MariaDB: Table name is returned as lowercase on macOS, so we fix it here.
				$row["Name"] = $name;
			}
			$return[$row["Name"]] = $row;
		}
		return $return;
	}

	/** Find out whether the identifier is view
	* @param TableStatus $table_status
	*/
	function is_view(array $table_status): bool {
		return $table_status["Engine"] === null;
	}

	/** Check if table supports foreign keys
	* @param TableStatus $table_status
	*/
	function fk_support(array $table_status): bool {
		return preg_match('~InnoDB|IBMDB2I' . (min_version(5.6) ? '|NDB' : '') . '~i', $table_status["Engine"]);
	}

	/** Get information about fields
	* @return Field[]
	*/
	function fields(string $table): array {
		$maria = (connection()->flavor == 'maria');
		$return = array();
		foreach (get_rows("SELECT * FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = " . q($table) . " ORDER BY ORDINAL_POSITION") as $row) {
			$field = $row["COLUMN_NAME"];
			$type = $row["COLUMN_TYPE"];
			$generation = $row["GENERATION_EXPRESSION"];
			$extra = $row["EXTRA"];
			// https://mariadb.com/kb/en/library/show-columns/, https://github.com/vrana/adminer/pull/359#pullrequestreview-276677186
			preg_match('~^(VIRTUAL|PERSISTENT|STORED)~', $extra, $generated);
			preg_match('~^([^( ]+)(?:\((.+)\))?( unsigned)?( zerofill)?$~', $type, $match_type);
			$default = $row["COLUMN_DEFAULT"];
			if ($default != "") {
				$is_text = preg_match('~text|json~', $match_type[1]);
				if (!$maria && $is_text) {
					// default value a'b of text column is stored as _utf8mb4\'a\\\'b\' in MySQL
					$default = preg_replace("~^(_\w+)?('.*')$~", '\2', stripslashes($default));
				}
				if ($maria || $is_text) {
					$default = ($default == "NULL" ? null : preg_replace_callback("~^'(.*)'$~", function ($match) {
						return stripslashes(str_replace("''", "'", $match[1]));
					}, $default));
				}
				if (!$maria && preg_match('~binary~', $match_type[1]) && preg_match('~^0x(\w*)$~', $default, $match)) {
					$default = pack("H*", $match[1]);
				}
			}
			$return[$field] = array(
				"field" => $field,
				"full_type" => $type,
				"type" => $match_type[1],
				"length" => $match_type[2],
				"unsigned" => ltrim($match_type[3] . $match_type[4]),
				"default" => ($generated
					? ($maria ? $generation : stripslashes($generation))
					: $default
				),
				"null" => ($row["IS_NULLABLE"] == "YES"),
				"auto_increment" => ($extra == "auto_increment"),
				"on_update" => (preg_match('~\bon update (\w+)~i', $extra, $match) ? $match[1] : ""), //! available since MySQL 5.1.23
				"collation" => $row["COLLATION_NAME"],
				"privileges" => array_flip(explode(",", "$row[PRIVILEGES],where,order")),
				"comment" => $row["COLUMN_COMMENT"],
				"primary" => ($row["COLUMN_KEY"] == "PRI"),
				"generated" => ($generated[1] == "PERSISTENT" ? "STORED" : $generated[1]),
			);
		}
		return $return;
	}

	/** Get table indexes
	* @return Index[]
	*/
	function indexes(string $table, ?Db $connection2 = null): array {
		$return = array();
		foreach (get_rows("SHOW INDEX FROM " . table($table), $connection2) as $row) {
			$name = $row["Key_name"];
			$return[$name]["type"] = ($name == "PRIMARY" ? "PRIMARY" : ($row["Index_type"] == "FULLTEXT" ? "FULLTEXT" : ($row["Non_unique"] ? ($row["Index_type"] == "SPATIAL" ? "SPATIAL" : "INDEX") : "UNIQUE")));
			$return[$name]["columns"][] = $row["Column_name"];
			$return[$name]["lengths"][] = ($row["Index_type"] == "SPATIAL" ? null : $row["Sub_part"]);
			$return[$name]["descs"][] = null;
			$return[$name]["algorithm"] = $row["Index_type"];
		}
		return $return;
	}

	/** Get foreign keys in table
	* @return ForeignKey[]
	*/
	function foreign_keys(string $table): array {
		static $pattern = '(?:`(?:[^`]|``)+`|"(?:[^"]|"")+")';
		$return = array();
		$create_table = get_val("SHOW CREATE TABLE " . table($table), 1);
		if ($create_table) {
			preg_match_all(
				"~CONSTRAINT ($pattern) FOREIGN KEY ?\\(((?:$pattern,? ?)+)\\) REFERENCES ($pattern)(?:\\.($pattern))? \\(((?:$pattern,? ?)+)\\)(?: ON DELETE (" . driver()->onActions . "))?(?: ON UPDATE (" . driver()->onActions . "))?~",
				$create_table,
				$matches,
				PREG_SET_ORDER
			);
			foreach ($matches as $match) {
				preg_match_all("~$pattern~", $match[2], $source);
				preg_match_all("~$pattern~", $match[5], $target);
				$return[idf_unescape($match[1])] = array(
					"db" => idf_unescape($match[4] != "" ? $match[3] : $match[4]),
					"table" => idf_unescape($match[4] != "" ? $match[4] : $match[3]),
					"source" => array_map('Adminer\idf_unescape', $source[0]),
					"target" => array_map('Adminer\idf_unescape', $target[0]),
					"on_delete" => ($match[6] ?: "RESTRICT"),
					"on_update" => ($match[7] ?: "RESTRICT"),
				);
			}
		}
		return $return;
	}

	/** Get view SELECT
	* @return array{select:string}
	*/
	function view(string $name): array {
		return array("select" => preg_replace('~^(?:[^`]|`[^`]*`)*\s+AS\s+~isU', '', get_val("SHOW CREATE VIEW " . table($name), 1)));
	}

	/** Get sorted grouped list of collations
	* @return string[][]
	*/
	function collations(): array {
		$return = array();
		foreach (get_rows("SHOW COLLATION") as $row) {
			if ($row["Default"]) {
				$return[$row["Charset"]][-1] = $row["Collation"];
			} else {
				$return[$row["Charset"]][] = $row["Collation"];
			}
		}
		ksort($return);
		foreach ($return as $key => $val) {
			sort($return[$key]);
		}
		return $return;
	}

	/** Find out if database is information_schema */
	function information_schema(?string $db): bool {
		return ($db == "information_schema")
			|| (min_version(5.5) && $db == "performance_schema");
	}

	/** Get escaped error message */
	function error(): string {
		return h(preg_replace('~^You have an error.*syntax to use~U', "Syntax error", connection()->error));
	}

	/** Create database
	* @return Result
	*/
	function create_database(string $db, string $collation) {
		return queries("CREATE DATABASE " . idf_escape($db) . ($collation ? " COLLATE " . q($collation) : ""));
	}

	/** Drop databases
	* @param list<string> $databases
	*/
	function drop_databases(array $databases): bool {
		$return = apply_queries("DROP DATABASE", $databases, 'Adminer\idf_escape');
		restart_session();
		set_session("dbs", null);
		return $return;
	}

	/** Rename database from DB
	* @param string $name new name
	*/
	function rename_database(string $name, string $collation): bool {
		$return = false;
		if (create_database($name, $collation)) {
			$tables = array();
			$views = array();
			foreach (tables_list() as $table => $type) {
				if ($type == 'VIEW') {
					$views[] = $table;
				} else {
					$tables[] = $table;
				}
			}
			$return = (!$tables && !$views) || move_tables($tables, $views, $name);
			drop_databases($return ? array(DB) : array());
		}
		return $return;
	}

	/** Generate modifier for auto increment column */
	function auto_increment(): string {
		$auto_increment_index = " PRIMARY KEY";
		// don't overwrite primary key by auto_increment
		if ($_GET["create"] != "" && $_POST["auto_increment_col"]) {
			foreach (indexes($_GET["create"]) as $index) {
				if (in_array($_POST["fields"][$_POST["auto_increment_col"]]["orig"], $index["columns"], true)) {
					$auto_increment_index = "";
					break;
				}
				if ($index["type"] == "PRIMARY") {
					$auto_increment_index = " UNIQUE";
				}
			}
		}
		return " AUTO_INCREMENT$auto_increment_index";
	}

	/** Run commands to create or alter table
	* @param string $table "" to create
	* @param string $name new name
	* @param list<array{string, list<string>, string}> $fields of [$orig, $process_field, $after]
	* @param string[] $foreign
	* @param numeric-string|'' $auto_increment
	* @param ?Partitions $partitioning null means remove partitioning
	* @return Result|bool
	*/
	function alter_table(string $table, string $name, array $fields, array $foreign, ?string $comment, string $engine, string $collation, string $auto_increment, ?array $partitioning) {
		$alter = array();
		foreach ($fields as $field) {
			if ($field[1]) {
				$default = $field[1][3];
				if (preg_match('~ GENERATED~', $default)) {
					// swap default and null
					$field[1][3] = (connection()->flavor == 'maria' ? "" : $field[1][2]); // MariaDB doesn't support NULL on virtual columns
					$field[1][2] = $default;
				}
				$alter[] = ($table != "" ? ($field[0] != "" ? "CHANGE " . idf_escape($field[0]) : "ADD") : " ") . " " . implode($field[1]) . ($table != "" ? $field[2] : "");
			} else {
				$alter[] = "DROP " . idf_escape($field[0]);
			}
		}
		$alter = array_merge($alter, $foreign);
		$status = ($comment !== null ? " COMMENT=" . q($comment) : "")
			. ($engine ? " ENGINE=" . q($engine) : "")
			. ($collation ? " COLLATE " . q($collation) : "")
			. ($auto_increment != "" ? " AUTO_INCREMENT=$auto_increment" : "")
		;

		if ($partitioning) {
			$partitions = array();
			if ($partitioning["partition_by"] == 'RANGE' || $partitioning["partition_by"] == 'LIST') {
				foreach ($partitioning["partition_names"] as $key => $val) {
					$value = $partitioning["partition_values"][$key];
					$partitions[] = "\n  PARTITION " . idf_escape($val) . " VALUES " . ($partitioning["partition_by"] == 'RANGE' ? "LESS THAN" : "IN") . ($value != "" ? " ($value)" : " MAXVALUE"); //! SQL injection
				}
			}
			// $partitioning["partition"] can be expression, not only column
			$status .= "\nPARTITION BY $partitioning[partition_by]($partitioning[partition])";
			if ($partitions) {
				$status .= " (" . implode(",", $partitions) . "\n)";
			} elseif ($partitioning["partitions"]) {
				$status .= " PARTITIONS " . (+$partitioning["partitions"]);
			}
		} elseif ($partitioning === null) {
			$status .= "\nREMOVE PARTITIONING";
		}

		if ($table == "") {
			return queries("CREATE TABLE " . table($name) . " (\n" . implode(",\n", $alter) . "\n)$status");
		}
		if ($table != $name) {
			$alter[] = "RENAME TO " . table($name);
		}
		if ($status) {
			$alter[] = ltrim($status);
		}
		return ($alter ? queries("ALTER TABLE " . table($table) . "\n" . implode(",\n", $alter)) : true);
	}

	/** Run commands to alter indexes
	* @param string $table escaped table name
	* @param list<array{string, string, 'DROP'|list<string>, 3?: string, 4?: string}> $alter of ["index type", "name", ["column definition", ...], "algorithm", "condition"] or ["index type", "name", "DROP"]
	* @return Result|bool
	*/
	function alter_indexes(string $table, $alter) {
		$changes = array();
		foreach ($alter as $val) {
			$changes[] = ($val[2] == "DROP"
				? "\nDROP INDEX " . idf_escape($val[1])
				: "\nADD $val[0] " . ($val[0] == "PRIMARY" ? "KEY " : "") . ($val[1] != "" ? idf_escape($val[1]) . " " : "") . "(" . implode(", ", $val[2]) . ")"
			);
		}
		return queries("ALTER TABLE " . table($table) . implode(",", $changes));
	}

	/** Run commands to truncate tables
	* @param list<string> $tables
	*/
	function truncate_tables(array $tables): bool {
		return apply_queries("TRUNCATE TABLE", $tables);
	}

	/** Drop views
	* @param list<string> $views
	* @return Result|bool
	*/
	function drop_views(array $views) {
		return queries("DROP VIEW " . implode(", ", array_map('Adminer\table', $views)));
	}

	/** Drop tables
	* @param list<string> $tables
	* @return Result|bool
	*/
	function drop_tables(array $tables) {
		return queries("DROP TABLE " . implode(", ", array_map('Adminer\table', $tables)));
	}

	/** Move tables to other schema
	* @param list<string> $tables
	* @param list<string> $views
	*/
	function move_tables(array $tables, array $views, string $target): bool {
		$rename = array();
		foreach ($tables as $table) {
			$rename[] = table($table) . " TO " . idf_escape($target) . "." . table($table);
		}
		if (!$rename || queries("RENAME TABLE " . implode(", ", $rename))) {
			$definitions = array();
			foreach ($views as $table) {
				$definitions[table($table)] = view($table);
			}
			connection()->select_db($target);
			$db = idf_escape(DB);
			foreach ($definitions as $name => $view) {
				if (!queries("CREATE VIEW $name AS " . str_replace(" $db.", " ", $view["select"])) || !queries("DROP VIEW $db.$name")) {
					return false;
				}
			}
			return true;
		}
		//! move triggers
		return false;
	}

	/** Copy tables to other schema
	* @param list<string> $tables
	* @param list<string> $views
	*/
	function copy_tables(array $tables, array $views, string $target): bool {
		queries("SET sql_mode = 'NO_AUTO_VALUE_ON_ZERO'");
		foreach ($tables as $table) {
			$name = ($target == DB ? table("copy_$table") : idf_escape($target) . "." . table($table));
			if (
				($_POST["overwrite"] && !queries("\nDROP TABLE IF EXISTS $name"))
				|| !queries("CREATE TABLE $name LIKE " . table($table))
				|| !queries("INSERT INTO $name SELECT * FROM " . table($table))
			) {
				return false;
			}
			foreach (get_rows("SHOW TRIGGERS LIKE " . q(addcslashes($table, "%_\\"))) as $row) {
				$trigger = $row["Trigger"];
				if (!queries("CREATE TRIGGER " . ($target == DB ? idf_escape("copy_$trigger") : idf_escape($target) . "." . idf_escape($trigger)) . " $row[Timing] $row[Event] ON $name FOR EACH ROW\n$row[Statement];")) {
					return false;
				}
			}
		}
		foreach ($views as $table) {
			$name = ($target == DB ? table("copy_$table") : idf_escape($target) . "." . table($table));
			$view = view($table);
			if (
				($_POST["overwrite"] && !queries("DROP VIEW IF EXISTS $name"))
				|| !queries("CREATE VIEW $name AS $view[select]") //! USE to avoid db.table
			) {
				return false;
			}
		}
		return true;
	}

	/** Get information about trigger
	* @param string $name trigger name
	* @return Trigger
	*/
	function trigger(string $name, string $table): array {
		if ($name == "") {
			return array();
		}
		$rows = get_rows("SHOW TRIGGERS WHERE `Trigger` = " . q($name));
		return reset($rows);
	}

	/** Get defined triggers
	* @return array{string, string}[]
	*/
	function triggers(string $table): array {
		$return = array();
		foreach (get_rows("SHOW TRIGGERS LIKE " . q(addcslashes($table, "%_\\"))) as $row) {
			$return[$row["Trigger"]] = array($row["Timing"], $row["Event"]);
		}
		return $return;
	}

	/** Get trigger options
	* @return array{Timing: list<string>, Event: list<string>, Type: list<string>}
	*/
	function trigger_options(): array {
		return array(
			"Timing" => array("BEFORE", "AFTER"),
			"Event" => array("INSERT", "UPDATE", "DELETE"),
			"Type" => array("FOR EACH ROW"),
		);
	}

	/** Get information about stored routine
	* @param 'FUNCTION'|'PROCEDURE' $type
	* @return Routine
	*/
	function routine(string $name, string $type): array {
		$aliases = array("bool", "boolean", "integer", "double precision", "real", "dec", "numeric", "fixed", "national char", "national varchar");
		$space = "(?:\\s|/\\*[\s\S]*?\\*/|(?:#|-- )[^\n]*\n?|--\r?\n)";
		$enum = driver()->enumLength;
		$type_pattern = "((" . implode("|", array_merge(array_keys(driver()->types()), $aliases)) . ")\\b(?:\\s*\\(((?:[^'\")]|$enum)++)\\))?"
			. "\\s*(zerofill\\s*)?(unsigned(?:\\s+zerofill)?)?)(?:\\s*(?:CHARSET|CHARACTER\\s+SET)\\s*['\"]?([^'\"\\s,]+)['\"]?)?(?:\\s*COLLATE\\s*['\"]?(?:[^'\"\\s,]+)['\"]?)?"; //! store COLLATE
		$pattern = "$space*(" . ($type == "FUNCTION" ? "" : driver()->inout) . ")?\\s*(?:`((?:[^`]|``)*)`\\s*|\\b(\\S+)\\s+)$type_pattern";
		$create = get_val("SHOW CREATE $type " . idf_escape($name), 2);
		preg_match("~\\(((?:$pattern\\s*,?)*)\\)\\s*" . ($type == "FUNCTION" ? "RETURNS\\s+$type_pattern\\s+" : "") . "(.*)~is", $create, $match);
		$fields = array();
		preg_match_all("~$pattern\\s*,?~is", $match[1], $matches, PREG_SET_ORDER);
		foreach ($matches as $param) {
			$fields[] = array(
				"field" => str_replace("``", "`", $param[2]) . $param[3],
				"type" => strtolower($param[5]),
				"length" => preg_replace_callback("~$enum~s", 'Adminer\normalize_enum', $param[6]),
				"unsigned" => strtolower(preg_replace('~\s+~', ' ', trim("$param[8] $param[7]"))),
				"null" => true,
				"full_type" => $param[4],
				"inout" => strtoupper($param[1]),
				"collation" => strtolower($param[9]),
			);
		}
		return array(
			"fields" => $fields,
			"comment" => get_val("SELECT ROUTINE_COMMENT FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = DATABASE() AND ROUTINE_NAME = " . q($name)),
		) + ($type != "FUNCTION" ? array("definition" => $match[11]) : array(
			"returns" => array("type" => $match[12], "length" => $match[13], "unsigned" => $match[15], "collation" => $match[16]),
			"definition" => $match[17],
			"language" => "SQL", // available in information_schema.ROUTINES.BODY_STYLE
		));
	}

	/** Get list of routines
	* @return list<string[]> ["SPECIFIC_NAME" => , "ROUTINE_NAME" => , "ROUTINE_TYPE" => , "DTD_IDENTIFIER" => ]
	*/
	function routines(): array {
		return get_rows("SELECT SPECIFIC_NAME, ROUTINE_NAME, ROUTINE_TYPE, DTD_IDENTIFIER FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = DATABASE()");
	}

	/** Get list of available routine languages
	* @return list<string>
	*/
	function routine_languages(): array {
		return array(); // "SQL" not required
	}

	/** Get routine signature
	* @param Routine $row
	*/
	function routine_id(string $name, array $row): string {
		return idf_escape($name);
	}

	/** Get last auto increment ID
	* @param Result|bool $result
	*/
	function last_id($result): string {
		return get_val("SELECT LAST_INSERT_ID()"); // mysql_insert_id() truncates bigint
	}

	/** Explain select
	* @return Result
	*/
	function explain(Db $connection, string $query) {
		return $connection->query("EXPLAIN " . (min_version(5.1) && !min_version(5.7) ? "PARTITIONS " : "") . $query);
	}

	/** Get approximate number of rows
	* @param TableStatus $table_status
	* @param list<string> $where
	* @return numeric-string|null null if approximate number can't be retrieved
	*/
	function found_rows(array $table_status, array $where) {
		return ($where || $table_status["Engine"] != "InnoDB" ? null : $table_status["Rows"]);
	}

	/** Get SQL command to create table */
	function create_sql(string $table, ?bool $auto_increment, string $style): string {
		$return = get_val("SHOW CREATE TABLE " . table($table), 1);
		if (!$auto_increment) {
			$return = preg_replace('~ AUTO_INCREMENT=\d+~', '', $return); //! skip comments
		}
		return $return;
	}

	/** Get SQL command to truncate table */
	function truncate_sql(string $table): string {
		return "TRUNCATE " . table($table);
	}

	/** Get SQL command to change database */
	function use_sql(string $database, string $style = ""): string {
		$name = idf_escape($database);
		$return = "";
		if (preg_match('~CREATE~', $style) && ($create = get_val("SHOW CREATE DATABASE $name", 1))) {
			set_utf8mb4($create);
			if ($style == "DROP+CREATE") {
				$return = "DROP DATABASE IF EXISTS $name;\n";
			}
			$return .= "$create;\n";
		}
		return $return . "USE $name";
	}

	/** Get SQL commands to create triggers */
	function trigger_sql(string $table): string {
		$return = "";
		foreach (get_rows("SHOW TRIGGERS LIKE " . q(addcslashes($table, "%_\\")), null, "-- ") as $row) {
			$return .= "\nCREATE TRIGGER " . idf_escape($row["Trigger"]) . " $row[Timing] $row[Event] ON " . table($row["Table"]) . " FOR EACH ROW\n$row[Statement];;\n";
		}
		return $return;
	}

	/** Get server variables
	* @return list<string[]> [[$name, $value]]
	*/
	function show_variables(): array {
		return get_rows("SHOW VARIABLES");
	}

	/** Get status variables
	* @return list<string[]> [[$name, $value]]
	*/
	function show_status(): array {
		return get_rows("SHOW STATUS");
	}

	/** Get process list
	* @return list<string[]> [$row]
	*/
	function process_list(): array {
		return get_rows("SHOW FULL PROCESSLIST");
	}

	/** Convert field in select and edit
	* @param Field $field
	* @return string|void
	*/
	function convert_field(array $field) {
		if (preg_match("~binary~", $field["type"])) {
			return "HEX(" . idf_escape($field["field"]) . ")";
		}
		if ($field["type"] == "bit") {
			return "BIN(" . idf_escape($field["field"]) . " + 0)"; // + 0 is required outside MySQLnd
		}
		if (preg_match("~geometry|point|linestring|polygon~", $field["type"])) {
			return (min_version(8) ? "ST_" : "") . "AsWKT(" . idf_escape($field["field"]) . ")";
		}
	}

	/** Convert value in edit after applying functions back
	* @param Field $field
	* @param string $return SQL expression
	*/
	function unconvert_field(array $field, string $return): string {
		if (preg_match("~binary~", $field["type"])) {
			$return = "UNHEX($return)";
		}
		if ($field["type"] == "bit") {
			$return = "CONVERT(b$return, UNSIGNED)";
		}
		if (preg_match("~geometry|point|linestring|polygon~", $field["type"])) {
			$prefix = (min_version(8) ? "ST_" : "");
			$return = $prefix . "GeomFromText($return, $prefix" . "SRID($field[field]))";
		}
		return $return;
	}

	/** Check whether a feature is supported
	* @param literal-string $feature check|comment|columns|copy|database|descidx|drop_col|dump|event|indexes|kill|materializedview
	* |move_col|privileges|procedure|processlist|routine|scheme|sequence|sql|status|table|trigger|type|variables|view|view_trigger
	*/
	function support(string $feature): bool {
		return preg_match(
			'~^(comment|columns|copy|database|drop_col|dump|indexes|kill|privileges|move_col|procedure|processlist|routine|sql|status|table|trigger|variables|view'
				. (min_version(5.1) ? '|event' : '')
				. (min_version(8) ? '|descidx' : '')
				. (min_version('8.0.16', '10.2.1') ? '|check' : '')
				. ')$~',
			$feature
		);
	}

	/** Kill a process
	* @param numeric-string $id
	* @return Result|bool
	*/
	function kill_process(string $id) {
		return queries("KILL " . number($id));
	}

	/** Return query to get connection ID */
	function connection_id(): string {
		return "SELECT CONNECTION_ID()";
	}

	/** Get maximum number of connections
	* @return numeric-string
	*/
	function max_connections(): string {
		return get_val("SELECT @@max_connections");
	}

	// Not used is MySQL but checked in compile.php:

	/** Get user defined types
	* @return string[] [$id => $name]
	*/
	function types(): array {
		return array();
	}

	/** Get values of user defined type */
	function type_values(int $id): string {
		return "";
	}

	/** Get existing schemas
	* @return list<string>
	*/
	function schemas(): array {
		return array();
	}

	/** Get current schema */
	function get_schema(): string {
		return "";
	}

	/** Set current schema
	*/
	function set_schema(string $schema, ?Db $connection2 = null): bool {
		return true;
	}
}
 // must be included as last driver

define('Adminer\JUSH', Driver::$jush);
define('Adminer\SERVER', "" . $_GET[DRIVER]); // read from pgsql=localhost, '' means default server
define('Adminer\DB', "$_GET[db]"); // for the sake of speed and size
define(
	'Adminer\ME',
	preg_replace('~\?.*~', '', relative_uri()) . '?'
		. (sid() ? SID . '&' : '')
		. (SERVER !== null ? DRIVER . "=" . urlencode(SERVER) . '&' : '')
		. ($_GET["ext"] ? "ext=" . urlencode($_GET["ext"]) . '&' : '')
		. (isset($_GET["username"]) ? "username=" . urlencode($_GET["username"]) . '&' : '')
		. (DB != "" ? 'db=' . urlencode(DB) . '&' . (isset($_GET["ns"]) ? "ns=" . urlencode($_GET["ns"]) . "&" : "") : '')
);

?>
<?php
/** Print HTML header
* @param string $title used in title, breadcrumb and heading, should be HTML escaped
* @param mixed $breadcrumb ["key" => "link", "key2" => ["link", "desc"]], null for nothing, false for driver only, true for driver and server
* @param string $title2 used after colon in title and heading, should be HTML escaped
*/
function page_header(string $title, string $error = "", $breadcrumb = array(), string $title2 = ""): void {
	page_headers();
	if (is_ajax() && $error) {
		page_messages($error);
		exit;
	}
	if (!ob_get_level()) {
		ob_start('ob_gzhandler', 4096);
	}
	$title_all = $title . ($title2 != "" ? ": $title2" : "");
	$title_page = strip_tags($title_all . (SERVER != "" && SERVER != "localhost" ? h(" - " . SERVER) : "") . " - " . adminer()->name());
	// initial-scale=1 is the default but Chrome 134 on iOS is not able to zoom out without it
	?>
<!DOCTYPE html>
<html lang="<?php echo LANG; ?>" dir="<?php echo lang(83); ?>">
<meta http-equiv="Content-Type" content="text/html; charset=utf-8">
<meta name="robots" content="noindex">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title><?php echo $title_page; ?></title>
<link rel="stylesheet" href="<?php echo h(preg_replace("~\\?.*~", "", ME) . "?file=default.css&version=5.4.1-dev"); ?>">
<?php

	$css = adminer()->css();
	if (is_int(key($css))) { // legacy return value
		$css = array_fill_keys($css, 'light');
	}
	$has_light = in_array('light', $css) || in_array('', $css);
	$has_dark = in_array('dark', $css) || in_array('', $css);
	$dark = ($has_light
		? ($has_dark ? null : false) // both styles - autoswitching, only adminer.css - light
		: ($has_dark ?: null) // only adminer-dark.css - dark, neither - autoswitching
	);
	$media = " media='(prefers-color-scheme: dark)'";
	if ($dark !== false) {
		echo "<link rel='stylesheet'" . ($dark ? "" : $media) . " href='" . h(preg_replace("~\\?.*~", "", ME) . "?file=dark.css&version=5.4.1-dev") . "'>\n";
	}
	echo "<meta name='color-scheme' content='" . ($dark === null ? "light dark" : ($dark ? "dark" : "light")) . "'>\n";

	// this is matched by compile.php
	echo script_src(preg_replace("~\\?.*~", "", ME) . "?file=functions.js&version=5.4.1-dev");
		if (adminer()->head($dark)) {
		echo "<link rel='icon' href='data:image/gif;base64,R0lGODlhEAAQAJEAAAQCBPz+/PwCBAROZCH5BAEAAAAALAAAAAAQABAAAAI2hI+pGO1rmghihiUdvUBnZ3XBQA7f05mOak1RWXrNq5nQWHMKvuoJ37BhVEEfYxQzHjWQ5qIAADs='>\n";
		echo "<link rel='apple-touch-icon' href='" . h(preg_replace("~\\?.*~", "", ME) . "?file=logo.png&version=5.4.1-dev") . "'>\n";
	}
	foreach ($css as $url => $mode) {
		$attrs = ($mode == 'dark' && !$dark
			? $media
			: ($mode == 'light' && $has_dark ? " media='(prefers-color-scheme: light)'" : "")
		);
		echo "<link rel='stylesheet'$attrs href='" . h($url) . "'>\n";
	}
	echo "\n<body class='" . lang(83) . " nojs";
	adminer()->bodyClass();
	echo "'>\n";
	$filename = get_temp_dir() . "/adminer.version";
	if (!$_COOKIE["adminer_version"] && function_exists('openssl_verify') && file_exists($filename) && filemtime($filename) + 86400 > time()) { // 86400 - 1 day in seconds
		$version = unserialize(file_get_contents($filename));
		$public = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwqWOVuF5uw7/+Z70djoK
RlHIZFZPO0uYRezq90+7Amk+FDNd7KkL5eDve+vHRJBLAszF/7XKXe11xwliIsFs
DFWQlsABVZB3oisKCBEuI71J4kPH8dKGEWR9jDHFw3cWmoH3PmqImX6FISWbG3B8
h7FIx3jEaw5ckVPVTeo5JRm/1DZzJxjyDenXvBQ/6o9DgZKeNDgxwKzH+sw9/YCO
jHnq1cFpOIISzARlrHMa/43YfeNRAm/tsBXjSxembBPo7aQZLAWHmaj5+K19H10B
nCpz9Y++cipkVEiKRGih4ZEvjoFysEOdRLj6WiD/uUNky4xGeA6LaJqh5XpkFkcQ
fQIDAQAB
-----END PUBLIC KEY-----
";
		if (openssl_verify($version["version"], base64_decode($version["signature"]), $public) == 1) {
			$_COOKIE["adminer_version"] = $version["version"]; // doesn't need to send to the browser
		}
	}
	echo script("mixin(document.body, {onkeydown: bodyKeydown, onclick: bodyClick"
		. (isset($_COOKIE["adminer_version"]) ? "" : ", onload: partial(verifyVersion, '" . VERSION . "', '" . js_escape(ME) . "', '" . get_token() . "')")
		. "});
document.body.classList.replace('nojs', 'js');
const offlineMessage = '" . js_escape(lang(84)) . "';
const thousandsSeparator = '" . js_escape(lang(4)) . "';")
	;
	echo "<div id='help' class='jush-" . JUSH . " jsonly hidden'></div>\n";
	echo script("mixin(qs('#help'), {onmouseover: () => { helpOpen = 1; }, onmouseout: helpMouseout});");
	echo "<div id='content'>\n";
	echo "<span id='menuopen' class='jsonly'>" . icon("move", "", "menu", "") . "</span>" . script("qs('#menuopen').onclick = event => { qs('#foot').classList.toggle('foot'); event.stopPropagation(); }");
	if ($breadcrumb !== null) {
		$link = substr(preg_replace('~\b(username|db|ns)=[^&]*&~', '', ME), 0, -1);
		echo '<p id="breadcrumb"><a href="' . h($link ?: ".") . '">' . get_driver(DRIVER) . '</a> Â» ';
		$link = substr(preg_replace('~\b(db|ns)=[^&]*&~', '', ME), 0, -1);
		$server = adminer()->serverName(SERVER);
		$server = ($server != "" ? $server : lang(32));
		if ($breadcrumb === false) {
			echo "$server\n";
		} else {
			echo "<a href='" . h($link) . "' accesskey='1' title='Alt+Shift+1'>$server</a> Â» ";
			if ($_GET["ns"] != "" || (DB != "" && is_array($breadcrumb))) {
				echo '<a href="' . h($link . "&db=" . urlencode(DB) . (support("scheme") ? "&ns=" : "")) . '">' . h(DB) . '</a> Â» ';
			}
			if (is_array($breadcrumb)) {
				if ($_GET["ns"] != "") {
					echo '<a href="' . h(substr(ME, 0, -1)) . '">' . h($_GET["ns"]) . '</a> Â» ';
				}
				foreach ($breadcrumb as $key => $val) {
					$desc = (is_array($val) ? $val[1] : h($val));
					if ($desc != "") {
						echo "<a href='" . h(ME . "$key=") . urlencode(is_array($val) ? $val[0] : $val) . "'>$desc</a> Â» ";
					}
				}
			}
			echo "$title\n";
		}
	}
	echo "<h2>$title_all</h2>\n";
	echo "<div id='ajaxstatus' class='jsonly hidden'></div>\n";
	restart_session();
	page_messages($error);
	$databases = &get_session("dbs");
	if (DB != "" && $databases && !in_array(DB, $databases, true)) {
		$databases = null;
	}
	stop_session();
	define('Adminer\PAGE_HEADER', 1);
}

/** Send HTTP headers */
function page_headers(): void {
	header("Content-Type: text/html; charset=utf-8");
	header("Cache-Control: no-cache");
	header("X-Frame-Options: deny"); // ClickJacking protection in IE8, Safari 4, Chrome 2, Firefox 3.6.9
	header("X-XSS-Protection: 0"); // prevents introducing XSS in IE8 by removing safe parts of the page
	header("X-Content-Type-Options: nosniff");
	header("Referrer-Policy: origin-when-cross-origin");
	foreach (adminer()->csp(csp()) as $csp) {
		$header = array();
		foreach ($csp as $key => $val) {
			$header[] = "$key $val";
		}
		header("Content-Security-Policy: " . implode("; ", $header));
	}
	adminer()->headers();
}

/** Get Content Security Policy headers
* @return list<string[]> of arrays with directive name in key, allowed sources in value
*/
function csp(): array {
	return array(
		array(
			"script-src" => "'self' 'unsafe-inline' 'nonce-" . get_nonce() . "' 'strict-dynamic'", // 'self' is a fallback for browsers not supporting 'strict-dynamic', 'unsafe-inline' is a fallback for browsers not supporting 'nonce-'
			"connect-src" => "'self'",
			"frame-src" => "https://www.adminer.org",
			"object-src" => "'none'",
			"base-uri" => "'none'",
			"form-action" => "'self'",
		),
	);
}

/** Get a CSP nonce
* @return string Base64 value
*/
function get_nonce(): string {
	static $nonce;
	if (!$nonce) {
		$nonce = base64_encode(rand_string());
	}
	return $nonce;
}

/** Print flash and error messages */
function page_messages(string $error): void {
	$uri = preg_replace('~^[^?]*~', '', $_SERVER["REQUEST_URI"]);
	$messages = idx($_SESSION["messages"], $uri);
	if ($messages) {
		echo "<div class='message'>" . implode("</div>\n<div class='message'>", $messages) . "</div>" . script("messagesPrint();");
		unset($_SESSION["messages"][$uri]);
	}
	if ($error) {
		echo "<div class='error'>$error</div>\n";
	}
	if (adminer()->error) { // separate <div>
		echo "<div class='error'>" . adminer()->error . "</div>\n";
	}
}

/** Print HTML footer
* @param ''|'auth'|'db'|'ns' $missing
*/
function page_footer(string $missing = ""): void {
	echo "</div>\n\n<div id='foot' class='foot'>\n<div id='menu'>\n";
	adminer()->navigation($missing);
	echo "</div>\n";
	if ($missing != "auth") {
		?>
<form action="" method="post">
<p class="logout">
<span><?php echo h($_GET["username"]) . "\n"; ?></span>
<input type="submit" name="logout" value="<?php echo lang(85); ?>" id="logout">
<?php echo input_token(); ?>
</form>
<?php
	}
	echo "</div>\n\n";
	echo script("setupSubmitHighlight(document);");
}

?>
<?php
/** PHP implementation of XXTEA encryption algorithm
* @author Ma Bingyao <andot@ujn.edu.cn>
* @link http://www.coolcode.cn/?action=show&id=128
*/

function int32(int $n): int {
	while ($n >= 2147483648) {
		$n -= 4294967296;
	}
	while ($n <= -2147483649) {
		$n += 4294967296;
	}
	return (int) $n;
}

/**
* @param int[] $v
*/
function long2str(array $v, bool $w): string {
	$s = '';
	foreach ($v as $val) {
		$s .= pack('V', $val);
	}
	if ($w) {
		return substr($s, 0, end($v));
	}
	return $s;
}

/**
* @return int[]
*/
function str2long(string $s, bool $w): array {
	$v = array_values(unpack('V*', str_pad($s, 4 * ceil(strlen($s) / 4), "\0")));
	if ($w) {
		$v[] = strlen($s);
	}
	return $v;
}

function xxtea_mx(int $z, int $y, int $sum, int $k): int {
	return int32((($z >> 5 & 0x7FFFFFF) ^ $y << 2) + (($y >> 3 & 0x1FFFFFFF) ^ $z << 4)) ^ int32(($sum ^ $y) + ($k ^ $z));
}

/** Cipher
* @param string $str plain-text password
* @return string binary cipher
*/
function encrypt_string(string $str, string $key): string {
	if ($str == "") {
		return "";
	}
	$key = array_values(unpack("V*", pack("H*", md5($key))));
	$v = str2long($str, true);
	$n = count($v) - 1;
	$z = $v[$n];
	$y = $v[0];
	$q = floor(6 + 52 / ($n + 1));
	$sum = 0;
	while ($q-- > 0) {
		$sum = int32($sum + 0x9E3779B9);
		$e = $sum >> 2 & 3;
		for ($p=0; $p < $n; $p++) {
			$y = $v[$p + 1];
			$mx = xxtea_mx($z, $y, $sum, $key[$p & 3 ^ $e]);
			$z = int32($v[$p] + $mx);
			$v[$p] = $z;
		}
		$y = $v[0];
		$mx = xxtea_mx($z, $y, $sum, $key[$p & 3 ^ $e]);
		$z = int32($v[$n] + $mx);
		$v[$n] = $z;
	}
	return long2str($v, false);
}

/** Decipher
* @param string $str binary cipher
* @return string|false plain-text password
*/
function decrypt_string(string $str, string $key) {
	if ($str == "") {
		return "";
	}
	if (!$key) {
		return false;
	}
	$key = array_values(unpack("V*", pack("H*", md5($key))));
	$v = str2long($str, false);
	$n = count($v) - 1;
	$z = $v[$n];
	$y = $v[0];
	$q = floor(6 + 52 / ($n + 1));
	$sum = int32($q * 0x9E3779B9);
	while ($sum) {
		$e = $sum >> 2 & 3;
		for ($p=$n; $p > 0; $p--) {
			$z = $v[$p - 1];
			$mx = xxtea_mx($z, $y, $sum, $key[$p & 3 ^ $e]);
			$y = int32($v[$p] - $mx);
			$v[$p] = $y;
		}
		$z = $v[$n];
		$mx = xxtea_mx($z, $y, $sum, $key[$p & 3 ^ $e]);
		$y = int32($v[0] - $mx);
		$v[0] = $y;
		$sum = int32($sum - 0x9E3779B9);
	}
	return long2str($v, true);
}

?>
<?php
$permanent = array();
if ($_COOKIE["adminer_permanent"]) {
	foreach (explode(" ", $_COOKIE["adminer_permanent"]) as $val) {
		list($key) = explode(":", $val);
		$permanent[$key] = $val;
	}
}

function add_invalid_login(): void {
	$base = get_temp_dir() . "/adminer.invalid";
	// adminer.invalid may not be writable by us, try the files with random suffixes
	foreach (glob("$base*") ?: array($base) as $filename) {
		$fp = file_open_lock($filename);
		if ($fp) {
			break;
		}
	}
	if (!$fp) {
		$fp = file_open_lock("$base-" . rand_string());
	}
	if (!$fp) {
		return;
	}
	$invalids = unserialize(stream_get_contents($fp));
	$time = time();
	if ($invalids) {
		foreach ($invalids as $ip => $val) {
			if ($val[0] < $time) {
				unset($invalids[$ip]);
			}
		}
	}
	$invalid = &$invalids[adminer()->bruteForceKey()];
	if (!$invalid) {
		$invalid = array($time + 30*60, 0); // active for 30 minutes
	}
	$invalid[1]++;
	file_write_unlock($fp, serialize($invalids));
}

/** @param string[] $permanent */
function check_invalid_login(array &$permanent): void {
	$invalids = array();
	foreach (glob(get_temp_dir() . "/adminer.invalid*") as $filename) {
		$fp = file_open_lock($filename);
		if ($fp) {
			$invalids = unserialize(stream_get_contents($fp));
			file_unlock($fp);
			break;
		}
	}
	/** @var array{int, int} */
	$invalid = idx($invalids, adminer()->bruteForceKey(), array());
	$next_attempt = ($invalid[1] > 29 ? $invalid[0] - time() : 0); // allow 30 invalid attempts
	if ($next_attempt > 0) { //! do the same with permanent login
		auth_error(lang(86, ceil($next_attempt / 60)), $permanent);
	}
}

$auth = $_POST["auth"];
if ($auth) {
	session_regenerate_id(); // defense against session fixation
	$vendor = $auth["driver"];
	$server = $auth["server"];
	$username = $auth["username"];
	$password = (string) $auth["password"];
	$db = $auth["db"];
	set_password($vendor, $server, $username, $password);
	$_SESSION["db"][$vendor][$server][$username][$db] = true;
	if ($auth["permanent"]) {
		$key = implode("-", array_map('base64_encode', array($vendor, $server, $username, $db)));
		$private = adminer()->permanentLogin(true);
		$permanent[$key] = "$key:" . base64_encode($private ? encrypt_string($password, $private) : "");
		cookie("adminer_permanent", implode(" ", $permanent));
	}
	if (
		count($_POST) == 1 // 1 - auth
		|| DRIVER != $vendor
		|| SERVER != $server
		|| $_GET["username"] !== $username // "0" == "00"
		|| DB != $db
	) {
		redirect(auth_url($vendor, $server, $username, $db));
	}

} elseif ($_POST["logout"] && (!$_SESSION["token"] || verify_token())) {
	foreach (array("pwds", "db", "dbs", "queries") as $key) {
		set_session($key, null);
	}
	unset_permanent($permanent);
	redirect(substr(preg_replace('~\b(username|db|ns)=[^&]*&~', '', ME), 0, -1), lang(87) . ' ' . lang(88));

} elseif ($permanent && !$_SESSION["pwds"]) {
	session_regenerate_id();
	$private = adminer()->permanentLogin();
	foreach ($permanent as $key => $val) {
		list(, $cipher) = explode(":", $val);
		list($vendor, $server, $username, $db) = array_map('base64_decode', explode("-", $key));
		set_password($vendor, $server, $username, decrypt_string(base64_decode($cipher), $private));
		$_SESSION["db"][$vendor][$server][$username][$db] = true;
	}
}

/** Remove credentials from permanent login
* @param string[] $permanent
*/
function unset_permanent(array &$permanent): void {
	foreach ($permanent as $key => $val) {
		list($vendor, $server, $username, $db) = array_map('base64_decode', explode("-", $key));
		if ($vendor == DRIVER && $server == SERVER && $username == $_GET["username"] && $db == DB) {
			unset($permanent[$key]);
		}
	}
	cookie("adminer_permanent", implode(" ", $permanent));
}

/** Render an error message and a login form
* @param string $error plain text
* @param string[] $permanent
* @return never
*/
function auth_error(string $error, array &$permanent) {
	$session_name = session_name();
	if (isset($_GET["username"])) {
		header("HTTP/1.1 403 Forbidden"); // 401 requires sending WWW-Authenticate header
		if (($_COOKIE[$session_name] || $_GET[$session_name]) && !$_SESSION["token"]) {
			$error = lang(89);
		} else {
			restart_session();
			add_invalid_login();
			$password = get_password();
			if ($password !== null) {
				if ($password === false) {
					$error .= ($error ? '<br>' : '') . lang(90, target_blank(), '<code>permanentLogin()</code>');
				}
				set_password(DRIVER, SERVER, $_GET["username"], null);
			}
			unset_permanent($permanent);
		}
	}
	if (!$_COOKIE[$session_name] && $_GET[$session_name] && ini_bool("session.use_only_cookies")) {
		$error = lang(91);
	}
	$params = session_get_cookie_params();
	cookie("adminer_key", ($_COOKIE["adminer_key"] ?: rand_string()), $params["lifetime"]);
	if (!$_SESSION["token"]) {
		$_SESSION["token"] = rand(1, 1e6); // this is for next attempt
	}
	page_header(lang(36), $error, null);
	echo "<form action='' method='post'>\n";
	echo "<div>";
	if (hidden_fields($_POST, array("auth"))) { // expired session
		echo "<p class='message'>" . lang(92) . "\n";
	}
	echo "</div>\n";
	adminer()->loginForm();
	echo "</form>\n";
	page_footer("auth");
	exit;
}

if (isset($_GET["username"]) && !class_exists('Adminer\Db')) {
	unset($_SESSION["pwds"][DRIVER]);
	unset_permanent($permanent);
	page_header(lang(93), lang(94, implode(", ", Driver::$extensions)), false);
	page_footer("auth");
	exit;
}

$connection = '';
if (isset($_GET["username"]) && is_string(get_password())) {
	list(, $port) = host_port(SERVER);
	if (preg_match('~^\s*([-+]?\d+)~', $port, $match) && ($match[1] < 1024 || $match[1] > 65535)) { // is_numeric('80#') would still connect to port 80
		auth_error(lang(95), $permanent);
	}
	check_invalid_login($permanent);
	$credentials = adminer()->credentials();
	$connection = Driver::connect($credentials[0], $credentials[1], $credentials[2]);
	if (is_object($connection)) {
		Db::$instance = $connection;
		Driver::$instance = new Driver($connection);
		if ($connection->flavor) {
			save_settings(array("vendor-" . DRIVER . "-" . SERVER => get_driver(DRIVER)));
		}
	}
}

$login = null;
if (!is_object($connection) || ($login = adminer()->login($_GET["username"], get_password())) !== true) {
	$error = (is_string($connection) ? nl_br(h($connection)) : (is_string($login) ? $login : lang(96)))
		. (preg_match('~^ | $~', get_password()) ? '<br>' . lang(97) : '');
	auth_error($error, $permanent);
}

if ($_POST["logout"] && $_SESSION["token"] && !verify_token()) {
	page_header(lang(85), lang(98));
	page_footer("db");
	exit;
}

if (!$_SESSION["token"]) {
	$_SESSION["token"] = rand(1, 1e6); // defense against cross-site request forgery
}
stop_session(true);
if ($auth && $_POST["token"]) {
	$_POST["token"] = get_token(); // reset token after explicit login
}

$error = ''; ///< @var string
if ($_POST) {
	if (!verify_token()) {
		$ini = "max_input_vars";
		$max_vars = ini_get($ini);
		if (extension_loaded("suhosin")) {
			foreach (array("suhosin.request.max_vars", "suhosin.post.max_vars") as $key) {
				$val = ini_get($key);
				if ($val && (!$max_vars || $val < $max_vars)) {
					$ini = $key;
					$max_vars = $val;
				}
			}
		}
		$error = (!$_POST["token"] && $max_vars
			? lang(99, "'$ini'")
			: lang(98) . ' ' . lang(100)
		);
	}

} elseif ($_SERVER["REQUEST_METHOD"] == "POST") {
	// posted form with no data means that post_max_size exceeded because Adminer always sends token at least
	$error = lang(101, "'post_max_size'");
	if (isset($_GET["sql"])) {
		$error .= ' ' . lang(102);
	}
}

?>
<?php
// This file is not used in Adminer Editor.

/** Print select result
* @param Result $result
* @param string[] $orgtables
* @param int|numeric-string $limit
* @return string[] $orgtables
*/
function print_select_result($result, ?Db $connection2 = null, array $orgtables = array(), $limit = 0): array {
	$links = array(); // colno => orgtable - create links from these columns
	$indexes = array(); // orgtable => array(column => colno) - primary keys
	$columns = array(); // orgtable => array(column => ) - not selected columns in primary key
	$blobs = array(); // colno => bool - display bytes for blobs
	$types = array(); // colno => type - display char in <code>
	$return = array(); // table => orgtable - mapping to use in EXPLAIN
	for ($i=0; (!$limit || $i < $limit) && ($row = $result->fetch_row()); $i++) {
		if (!$i) {
			echo "<div class='scrollable'>\n";
			echo "<table class='nowrap odds'>\n";
			echo "<thead><tr>";
			for ($j=0; $j < count($row); $j++) {
				$field = $result->fetch_field();
				$name = $field->name;
				$orgtable = (isset($field->orgtable) ? $field->orgtable : "");
				$orgname = (isset($field->orgname) ? $field->orgname : $name);
				if ($orgtables && JUSH == "sql") { // MySQL EXPLAIN
					$links[$j] = ($name == "table" ? "table=" : ($name == "possible_keys" ? "indexes=" : null));
				} elseif ($orgtable != "") {
					if (isset($field->table)) {
						$return[$field->table] = $orgtable;
					}
					if (!isset($indexes[$orgtable])) {
						// find primary key in each table
						$indexes[$orgtable] = array();
						foreach (indexes($orgtable, $connection2) as $index) {
							if ($index["type"] == "PRIMARY") {
								$indexes[$orgtable] = array_flip($index["columns"]);
								break;
							}
						}
						$columns[$orgtable] = $indexes[$orgtable];
					}
					if (isset($columns[$orgtable][$orgname])) {
						unset($columns[$orgtable][$orgname]);
						$indexes[$orgtable][$orgname] = $j;
						$links[$j] = $orgtable;
					}
				}
				if ($field->charsetnr == 63) { // 63 - binary
					$blobs[$j] = true;
				}
				$types[$j] = $field->type;
				echo "<th" . ($orgtable != "" || $field->name != $orgname ? " title='" . h(($orgtable != "" ? "$orgtable." : "") . $orgname) . "'" : "") . ">" . h($name)
					. ($orgtables ? doc_link(array(
						'sql' => "explain-output.html#explain_" . strtolower($name),
						'mariadb' => "explain/#the-columns-in-explain-select",
					)) : "")
				;
			}
			echo "</thead>\n";
		}
		echo "<tr>";
		foreach ($row as $key => $val) {
			$link = "";
			if (isset($links[$key]) && !$columns[$links[$key]]) {
				if ($orgtables && JUSH == "sql") { // MySQL EXPLAIN
					$table = $row[array_search("table=", $links)];
					$link = ME . $links[$key] . urlencode($orgtables[$table] != "" ? $orgtables[$table] : $table);
				} else {
					$link = ME . "edit=" . urlencode($links[$key]);
					foreach ($indexes[$links[$key]] as $col => $j) {
						if ($row[$j] === null) {
							$link = "";
							break;
						}
						$link .= "&where" . urlencode("[" . bracket_escape($col) . "]") . "=" . urlencode($row[$j]);
					}
				}
			} elseif (is_url($val)) {
				$link = $val;
			}
			if ($val === null) {
				$val = "<i>NULL</i>";
			} elseif ($blobs[$key] && !is_utf8($val)) {
				$val = "<i>" . lang(45, strlen($val)) . "</i>"; //! link to download
			} else {
				$val = h($val);
				if ($types[$key] == 254) { // 254 - char
					$val = "<code>$val</code>";
				}
			}
			if ($link) {
				$val = "<a href='" . h($link) . "'" . (is_url($link) ? target_blank() : '') . ">$val</a>";
			}
			// https://dev.mysql.com/doc/dev/mysql-server/latest/field__types_8h.html
			echo "<td" . ($types[$key] <= 9 || $types[$key] == 246 ? " class='number'" : "") . ">$val";
		}
	}
	echo ($i ? "</table>\n</div>" : "<p class='message'>" . lang(12)) . "\n";
	return $return;
}

/** Get referencable tables with single column primary key except self
* @return array<string, Field> [$table_name => $field]
*/
function referencable_primary(string $self): array {
	$return = array(); // table_name => field
	foreach (table_status('', true) as $table_name => $table) {
		if ($table_name != $self && fk_support($table)) {
			foreach (fields($table_name) as $field) {
				if ($field["primary"]) {
					if ($return[$table_name]) { // multi column primary key
						unset($return[$table_name]);
						break;
					}
					$return[$table_name] = $field;
				}
			}
		}
	}
	return $return;
}

/** Print SQL <textarea> tag
* @param string|list<array{string}> $value
*/
function textarea(string $name, $value, int $rows = 10, int $cols = 80): void {
	echo "<textarea name='" . h($name) . "' rows='$rows' cols='$cols' class='sqlarea jush-" . JUSH . "' spellcheck='false' wrap='off'>";
	if (is_array($value)) {
		foreach ($value as $val) { // not implode() to save memory
			echo h($val[0]) . "\n\n\n"; // $val == array($query, $time, $elapsed)
		}
	} else {
		echo h($value);
	}
	echo "</textarea>";
}

/** Generate HTML <select> or <input> if $options are empty
* @param string[] $options
*/
function select_input(string $attrs, array $options, ?string $value = "", string $onchange = "", string $placeholder = ""): string {
	$tag = ($options ? "select" : "input");
	return "<$tag$attrs" . ($options
		? "><option value=''>$placeholder" . optionlist($options, $value, true) . "</select>"
		: " size='10' value='" . h($value) . "' placeholder='$placeholder'>"
	) . ($onchange ? script("qsl('$tag').onchange = $onchange;", "") : ""); //! use oninput for input
}

/** Print one row in JSON object
* @param string $key or "" to close the object
* @param string|int $val
*/
function json_row(string $key, $val = null, bool $escape = true): void {
	static $first = true;
	if ($first) {
		echo "{";
	}
	if ($key != "") {
		echo ($first ? "" : ",") . "\n\t\"" . addcslashes($key, "\r\n\t\"\\/") . '": ' . ($val !== null ? ($escape ? '"' . addcslashes($val, "\r\n\"\\/") . '"' : $val) : 'null');
		$first = false;
	} else {
		echo "\n}\n";
		$first = true;
	}
}

/** Print table columns for type edit
* @param Field $field
* @param list<string> $collations
* @param string[] $foreign_keys
* @param list<string> $extra_types extra types to prepend
*/
function edit_type(string $key, array $field, array $collations, array $foreign_keys = array(), array $extra_types = array()): void {
	$type = $field["type"];
	echo "<td><select name='" . h($key) . "[type]' class='type' aria-labelledby='label-type'>";
	if ($type && !array_key_exists($type, driver()->types()) && !isset($foreign_keys[$type]) && !in_array($type, $extra_types)) {
		$extra_types[] = $type;
	}
	$structured_types = driver()->structuredTypes();
	if ($foreign_keys) {
		$structured_types[lang(103)] = $foreign_keys;
	}
	echo optionlist(array_merge($extra_types, $structured_types), $type);
	echo "</select><td>";
	echo "<input name='" . h($key) . "[length]' value='" . h($field["length"]) . "' size='3'"
		. (!$field["length"] && preg_match('~var(char|binary)$~', $type) ? " class='required'" : "") //! type="number" with enabled JavaScript
		. " aria-labelledby='label-length'>";
	echo "<td class='options'>";
	echo ($collations
		? "<input list='collations' name='" . h($key) . "[collation]'" . (preg_match('~(char|text|enum|set)$~', $type) ? "" : " class='hidden'") . " value='" . h($field["collation"]) . "' placeholder='(" . lang(104) . ")'>"
		: ''
	);
	echo (driver()->unsigned ? "<select name='" . h($key) . "[unsigned]'" . (!$type || preg_match(number_type(), $type) ? "" : " class='hidden'") . '><option>' . optionlist(driver()->unsigned, $field["unsigned"]) . '</select>' : '');
	echo (isset($field['on_update']) ? "<select name='" . h($key) . "[on_update]'" . (preg_match('~timestamp|datetime~', $type) ? "" : " class='hidden'") . '>'
		. optionlist(array("" => "(" . lang(105) . ")", "CURRENT_TIMESTAMP"), (preg_match('~^CURRENT_TIMESTAMP~i', $field["on_update"]) ? "CURRENT_TIMESTAMP" : $field["on_update"]))
		. '</select>' : ''
	);
	echo ($foreign_keys
		? "<select name='" . h($key) . "[on_delete]'" . (preg_match("~`~", $type) ? "" : " class='hidden'") . "><option value=''>(" . lang(106) . ")" . optionlist(explode("|", driver()->onActions), $field["on_delete"]) . "</select> "
		: " " // space for IE
	);
}

/** Filter length value including enums */
function process_length(?string $length): string {
	$enum_length = driver()->enumLength;
	return (preg_match("~^\\s*\\(?\\s*$enum_length(?:\\s*,\\s*$enum_length)*+\\s*\\)?\\s*\$~", $length) && preg_match_all("~$enum_length~", $length, $matches)
		? "(" . implode(",", $matches[0]) . ")"
		: preg_replace('~^[0-9].*~', '(\0)', preg_replace('~[^-0-9,+()[\]]~', '', $length))
	);
}

/** Create SQL string from field type
* @param FieldType $field
*/
function process_type(array $field, string $collate = "COLLATE"): string {
	return " $field[type]"
		. process_length($field["length"])
		. (preg_match(number_type(), $field["type"]) && in_array($field["unsigned"], driver()->unsigned) ? " $field[unsigned]" : "")
		. (preg_match('~char|text|enum|set~', $field["type"]) && $field["collation"] ? " $collate " . (JUSH == "mssql" ? $field["collation"] : q($field["collation"])) : "")
	;
}

/** Create SQL string from field
* @param Field $field basic field information
* @param Field $type_field information about field type
* @return list<string> ["field", "type", "NULL", "DEFAULT", "ON UPDATE", "COMMENT", "AUTO_INCREMENT"]
*/
function process_field(array $field, array $type_field): array {
	// MariaDB exports CURRENT_TIMESTAMP as a function.
	if ($field["on_update"]) {
		$field["on_update"] = str_ireplace("current_timestamp()", "CURRENT_TIMESTAMP", $field["on_update"]);
	}
	return array(
		idf_escape(trim($field["field"])),
		process_type($type_field),
		($field["null"] ? " NULL" : " NOT NULL"), // NULL for timestamp
		default_value($field),
		(preg_match('~timestamp|datetime~', $field["type"]) && $field["on_update"] ? " ON UPDATE $field[on_update]" : ""),
		(support("comment") && $field["comment"] != "" ? " COMMENT " . q($field["comment"]) : ""),
		($field["auto_increment"] ? auto_increment() : null),
	);
}

/** Get default value clause
* @param Field $field
*/
function default_value(array $field): string {
	$default = $field["default"];
	$generated = $field["generated"];
	return ($default === null ? "" : (in_array($generated, driver()->generated)
		? (JUSH == "mssql" ? " AS ($default)" . ($generated == "VIRTUAL" ? "" : " $generated") . "" : " GENERATED ALWAYS AS ($default) $generated")
		: " DEFAULT " . (!preg_match('~^GENERATED ~i', $default) && (preg_match('~char|binary|text|json|enum|set~', $field["type"]) || preg_match('~^(?![a-z])~i', $default))
			? (JUSH == "sql" && preg_match('~text|json~', $field["type"]) ? "(" . q($default) . ")" : q($default)) // MySQL requires () around default value of text column
			: str_ireplace("current_timestamp()", "CURRENT_TIMESTAMP", (JUSH == "sqlite" ? "($default)" : $default))
		)
	));
}

/** Get type class to use in CSS
* @return string|void class=''
*/
function type_class(string $type) {
	foreach (
		array(
			'char' => 'text',
			'date' => 'time|year',
			'binary' => 'blob',
			'enum' => 'set',
		) as $key => $val
	) {
		if (preg_match("~$key|$val~", $type)) {
			return " class='$key'";
		}
	}
}

/** Print table interior for fields editing
* @param (Field|RoutineField)[] $fields
* @param list<string> $collations
* @param 'TABLE'|'PROCEDURE' $type
* @param string[] $foreign_keys
*/
function edit_fields(array $fields, array $collations, $type = "TABLE", array $foreign_keys = array()): void {
	$fields = array_values($fields);
	$default_class = (($_POST ? $_POST["defaults"] : get_setting("defaults")) ? "" : " class='hidden'");
	$comment_class = (($_POST ? $_POST["comments"] : get_setting("comments")) ? "" : " class='hidden'");
	echo "<thead><tr>\n";
	echo ($type == "PROCEDURE" ? "<td>" : "");
	echo "<th id='label-name'>" . ($type == "TABLE" ? lang(107) : lang(108));
	echo "<td id='label-type'>" . lang(47) . "<textarea id='enum-edit' rows='4' cols='12' wrap='off' style='display: none;'></textarea>" . script("qs('#enum-edit').onblur = editingLengthBlur;");
	echo "<td id='label-length'>" . lang(109);
	echo "<td>" . lang(110); // no label required, options have their own label
	if ($type == "TABLE") {
		echo "<td id='label-null'>NULL\n";
		echo "<td><input type='radio' name='auto_increment_col' value=''><abbr id='label-ai' title='" . lang(49) . "'>AI</abbr>";
		echo doc_link(array(
			'sql' => "example-auto-increment.html",
			'mariadb' => "auto_increment/",
			'sqlite' => "autoinc.html",
			'pgsql' => "datatype-numeric.html#DATATYPE-SERIAL",
			'mssql' => "t-sql/statements/create-table-transact-sql-identity-property",
		));
		echo "<td id='label-default'$default_class>" . lang(50);
		echo (support("comment") ? "<td id='label-comment'$comment_class>" . lang(48) : "");
	}
	echo "<td>" . icon("plus", "add[" . (support("move_col") ? 0 : count($fields)) . "]", "+", lang(111));
	echo "</thead>\n<tbody>\n";
	echo script("mixin(qsl('tbody'), {onclick: editingClick, onkeydown: editingKeydown, oninput: editingInput});");
	foreach ($fields as $i => $field) {
		$i++;
		$orig = $field[($_POST ? "orig" : "field")];
		$display = (isset($_POST["add"][$i-1]) || (isset($field["field"]) && !idx($_POST["drop_col"], $i))) && (support("drop_col") || $orig == "");
		echo "<tr" . ($display ? "" : " style='display: none;'") . ">\n";
		echo ($type == "PROCEDURE" ? "<td>" . html_select("fields[$i][inout]", explode("|", driver()->inout), $field["inout"]) : "") . "<th>";
		if ($display) {
			echo "<input name='fields[$i][field]' value='" . h($field["field"]) . "' data-maxlength='64' autocapitalize='off' aria-labelledby='label-name'" . (isset($_POST["add"][$i-1]) ? " autofocus" : "") . ">";
		}
		echo input_hidden("fields[$i][orig]", $orig);
		edit_type("fields[$i]", $field, $collations, $foreign_keys);
		if ($type == "TABLE") {
			echo "<td>" . checkbox("fields[$i][null]", 1, $field["null"], "", "", "block", "label-null");
			echo "<td><label class='block'><input type='radio' name='auto_increment_col' value='$i'" . ($field["auto_increment"] ? " checked" : "") . " aria-labelledby='label-ai'></label>";
			echo "<td$default_class>" . (driver()->generated
				? html_select("fields[$i][generated]", array_merge(array("", "DEFAULT"), driver()->generated), $field["generated"]) . " "
				: checkbox("fields[$i][generated]", 1, $field["generated"], "", "", "", "label-default")
			);
			echo "<input name='fields[$i][default]' value='" . h($field["default"]) . "' aria-labelledby='label-default'>";
			echo (support("comment") ? "<td$comment_class><input name='fields[$i][comment]' value='" . h($field["comment"]) . "' data-maxlength='" . (min_version(5.5) ? 1024 : 255) . "' aria-labelledby='label-comment'>" : "");
		}
		echo "<td>";
		echo (support("move_col") ?
			icon("plus", "add[$i]", "+", lang(111)) . " "
			. icon("up", "up[$i]", "â†‘", lang(112)) . " "
			. icon("down", "down[$i]", "â†“", lang(113)) . " "
		: "");
		echo ($orig == "" || support("drop_col") ? icon("cross", "drop_col[$i]", "x", lang(114)) : "");
	}
}

/** Move fields up and down or add field
* @param Field[] $fields
*/
function process_fields(array &$fields): bool {
	$offset = 0;
	if ($_POST["up"]) {
		$last = 0;
		foreach ($fields as $key => $field) {
			if (key($_POST["up"]) == $key) {
				unset($fields[$key]);
				array_splice($fields, $last, 0, array($field));
				break;
			}
			if (isset($field["field"])) {
				$last = $offset;
			}
			$offset++;
		}
	} elseif ($_POST["down"]) {
		$found = false;
		foreach ($fields as $key => $field) {
			if (isset($field["field"]) && $found) {
				unset($fields[key($_POST["down"])]);
				array_splice($fields, $offset, 0, array($found));
				break;
			}
			if (key($_POST["down"]) == $key) {
				$found = $field;
			}
			$offset++;
		}
	} elseif ($_POST["add"]) {
		$fields = array_values($fields);
		array_splice($fields, key($_POST["add"]), 0, array(array()));
	} elseif (!$_POST["drop_col"]) {
		return false;
	}
	return true;
}

/** Callback used in routine()
* @param list<string> $match
*/
function normalize_enum(array $match): string {
	$val = $match[0];
	return "'" . str_replace("'", "''", addcslashes(stripcslashes(str_replace($val[0] . $val[0], $val[0], substr($val, 1, -1))), '\\')) . "'";
}

/** Issue grant or revoke commands
* @param 'GRANT'|'REVOKE' $grant
* @param list<string> $privileges
* @return Result|bool
*/
function grant(string $grant, array $privileges, ?string $columns, string $on) {
	if (!$privileges) {
		return true;
	}
	if ($privileges == array("ALL PRIVILEGES", "GRANT OPTION")) {
		// can't be granted or revoked together
		return ($grant == "GRANT"
			? queries("$grant ALL PRIVILEGES$on WITH GRANT OPTION")
			: queries("$grant ALL PRIVILEGES$on") && queries("$grant GRANT OPTION$on")
		);
	}
	return queries("$grant " . preg_replace('~(GRANT OPTION)\([^)]*\)~', '\1', implode("$columns, ", $privileges) . $columns) . $on);
}

/** Drop old object and create a new one
* @param string $drop drop old object query
* @param string $create create new object query
* @param string $drop_created drop new object query
* @param string $test create test object query
* @param string $drop_test drop test object query
* @return void redirect on success
*/
function drop_create(string $drop, string $create, string $drop_created, string $test, string $drop_test, string $location, string $message_drop, string $message_alter, string $message_create, string $old_name, string $new_name): void {
	if ($_POST["drop"]) {
		query_redirect($drop, $location, $message_drop);
	} elseif ($old_name == "") {
		query_redirect($create, $location, $message_create);
	} elseif ($old_name != $new_name) {
		$created = queries($create);
		queries_redirect($location, $message_alter, $created && queries($drop));
		if ($created) {
			queries($drop_created);
		}
	} else {
		queries_redirect(
			$location,
			$message_alter,
			queries($test) && queries($drop_test) && queries($drop) && queries($create)
		);
	}
}

/** Generate SQL query for creating trigger
* @param Trigger $row
*/
function create_trigger(string $on, array $row): string {
	$timing_event = " $row[Timing] $row[Event]" . (preg_match('~ OF~', $row["Event"]) ? " $row[Of]" : ""); // SQL injection
	return "CREATE TRIGGER "
		. idf_escape($row["Trigger"])
		. (JUSH == "mssql" ? $on . $timing_event : $timing_event . $on)
		. rtrim(" $row[Type]\n$row[Statement]", ";")
		. ";"
	;
}

/** Generate SQL query for creating routine
* @param 'PROCEDURE'|'FUNCTION' $routine
* @param Routine $row
*/
function create_routine($routine, array $row): string {
	$set = array();
	$fields = (array) $row["fields"];
	ksort($fields); // enforce fields order
	foreach ($fields as $field) {
		if ($field["field"] != "") {
			$set[] = (preg_match("~^(" . driver()->inout . ")\$~", $field["inout"]) ? "$field[inout] " : "") . idf_escape($field["field"]) . process_type($field, "CHARACTER SET");
		}
	}
	$definition = rtrim($row["definition"], ";");
	return "CREATE $routine "
		. idf_escape(trim($row["name"]))
		. " (" . implode(", ", $set) . ")"
		. ($routine == "FUNCTION" ? " RETURNS" . process_type($row["returns"], "CHARACTER SET") : "")
		. ($row["language"] ? " LANGUAGE $row[language]" : "")
		. (JUSH == "pgsql" ? " AS " . q($definition) : "\n$definition;")
	;
}

/** Remove current user definer from SQL command */
function remove_definer(string $query): string {
	return preg_replace('~^([A-Z =]+) DEFINER=`' . preg_replace('~@(.*)~', '`@`(%|\1)', logged_user()) . '`~', '\1', $query); //! proper escaping of user
}

/** Format foreign key to use in SQL query
* @param ForeignKey $foreign_key
*/
function format_foreign_key(array $foreign_key): string {
	$db = $foreign_key["db"];
	$ns = $foreign_key["ns"];
	return " FOREIGN KEY (" . implode(", ", array_map('Adminer\idf_escape', $foreign_key["source"])) . ") REFERENCES "
		. ($db != "" && $db != $_GET["db"] ? idf_escape($db) . "." : "")
		. ($ns != "" && $ns != $_GET["ns"] ? idf_escape($ns) . "." : "")
		. idf_escape($foreign_key["table"])
		. " (" . implode(", ", array_map('Adminer\idf_escape', $foreign_key["target"])) . ")" //! reuse $name - check in older MySQL versions
		. (preg_match("~^(" . driver()->onActions . ")\$~", $foreign_key["on_delete"]) ? " ON DELETE $foreign_key[on_delete]" : "")
		. (preg_match("~^(" . driver()->onActions . ")\$~", $foreign_key["on_update"]) ? " ON UPDATE $foreign_key[on_update]" : "")
	;
}

/** Add a file to TAR
* @param TmpFile $tmp_file
* @return void prints the output
*/
function tar_file(string $filename, $tmp_file): void {
	$return = pack("a100a8a8a8a12a12", $filename, 644, 0, 0, decoct($tmp_file->size), decoct(time()));
	$checksum = 8*32; // space for checksum itself
	for ($i=0; $i < strlen($return); $i++) {
		$checksum += ord($return[$i]);
	}
	$return .= sprintf("%06o", $checksum) . "\0 ";
	echo $return;
	echo str_repeat("\0", 512 - strlen($return));
	$tmp_file->send();
	echo str_repeat("\0", 511 - ($tmp_file->size + 511) % 512);
}

/** Get INI bytes value */
function ini_bytes(string $ini): int {
	$val = ini_get($ini);
	switch (strtolower(substr($val, -1))) {
		case 'g':
			$val = (int) $val * 1024; // no break
		case 'm':
			$val = (int) $val * 1024; // no break
		case 'k':
			$val = (int) $val * 1024;
	}
	return $val;
}

/** Create link to database documentation
* @param string[] $paths JUSH => $path
* @param string $text HTML code
* @return string HTML code
*/
function doc_link(array $paths, string $text = "<sup>?</sup>"): string {
	$server_info = connection()->server_info;
	$version = preg_replace('~^(\d\.?\d).*~s', '\1', $server_info); // two most significant digits
	$urls = array(
		'sql' => "https://dev.mysql.com/doc/refman/$version/en/",
		'sqlite' => "https://www.sqlite.org/",
		'pgsql' => "https://www.postgresql.org/docs/" . (connection()->flavor == 'cockroach' ? "current" : $version) . "/",
		'mssql' => "https://learn.microsoft.com/en-us/sql/",
		'oracle' => "https://www.oracle.com/pls/topic/lookup?ctx=db" . preg_replace('~^.* (\d+)\.(\d+)\.\d+\.\d+\.\d+.*~s', '\1\2', $server_info) . "&id=",
	);
	if (connection()->flavor == 'maria') {
		$urls['sql'] = "https://mariadb.com/kb/en/";
		$paths['sql'] = (isset($paths['mariadb']) ? $paths['mariadb'] : str_replace(".html", "/", $paths['sql']));
	}
	return ($paths[JUSH] ? "<a href='" . h($urls[JUSH] . $paths[JUSH] . (JUSH == 'mssql' ? "?view=sql-server-ver$version" : "")) . "'" . target_blank() . ">$text</a>" : "");
}

/** Compute size of database
* @return string formatted
*/
function db_size(string $db): string {
	if (!connection()->select_db($db)) {
		return "?";
	}
	$return = 0;
	foreach (table_status() as $table_status) {
		$return += $table_status["Data_length"] + $table_status["Index_length"];
	}
	return format_number($return);
}

/** Print SET NAMES if utf8mb4 might be needed */
function set_utf8mb4(string $create): void {
	static $set = false;
	if (!$set && preg_match('~\butf8mb4~i', $create)) { // possible false positive
		$set = true;
		echo "SET NAMES " . charset(connection()) . ";\n\n";
	}
}

?>
<?php
if (isset($_GET["status"])) {
	$_GET["variables"] = $_GET["status"];
}
if (isset($_GET["import"])) {
	$_GET["sql"] = $_GET["import"];
}

if (
	!(DB != ""
		? connection()->select_db(DB)
		: isset($_GET["sql"]) || isset($_GET["dump"]) || isset($_GET["database"]) || isset($_GET["processlist"]) || isset($_GET["privileges"]) || isset($_GET["user"]) || isset($_GET["variables"])
			|| $_GET["script"] == "connect" || $_GET["script"] == "kill"
	)
) {
	if (DB != "" || $_GET["refresh"]) {
		restart_session();
		set_session("dbs", null);
	}
	if (DB != "") {
		header("HTTP/1.1 404 Not Found");
		page_header(lang(35) . ": " . h(DB), lang(115), true);
	} else {
		if ($_POST["db"] && !$error) {
			queries_redirect(substr(ME, 0, -1), lang(116), drop_databases($_POST["db"]));
		}

		page_header(lang(117), $error, false);
		echo "<p class='links'>\n";
		foreach (
			array(
				'database' => lang(118),
				'privileges' => lang(69),
				'processlist' => lang(119),
				'variables' => lang(120),
				'status' => lang(121),
			) as $key => $val
		) {
			if (support($key)) {
				echo "<a href='" . h(ME) . "$key='>$val</a>\n";
			}
		}
		echo "<p>" . lang(122, get_driver(DRIVER), "<b>" . h(connection()->server_info) . "</b>", "<b>" . connection()->extension . "</b>") . "\n";
		echo "<p>" . lang(123, "<b>" . h(logged_user()) . "</b>") . "\n";

		$databases = adminer()->databases();
		if ($databases) {
			$scheme = support("scheme");
			$collations = collations();
			echo "<form action='' method='post'>\n";
			echo "<table class='checkable odds'>\n";
			echo script("mixin(qsl('table'), {onclick: tableClick, ondblclick: partialArg(tableClick, true)});");
			echo "<thead><tr>"
				. (support("database") ? "<td>" : "")
				. "<th>" . lang(35) . (get_session("dbs") !== null ? " - <a href='" . h(ME) . "refresh=1'>" . lang(124) . "</a>" : "")
				. "<td>" . lang(125)
				. "<td>" . lang(126)
				. "<td>" . lang(127) . " - <a href='" . h(ME) . "dbsize=1'>" . lang(128) . "</a>" . script("qsl('a').onclick = partial(ajaxSetHtml, '" . js_escape(ME) . "script=connect');", "")
				. "</thead>\n"
			;

			$databases = ($_GET["dbsize"] ? count_tables($databases) : array_flip($databases));
			foreach ($databases as $db => $tables) {
				$root = h(ME) . "db=" . urlencode($db);
				$id = h("Db-" . $db);
				echo "<tr>" . (support("database") ? "<td>" . checkbox("db[]", $db, in_array($db, (array) $_POST["db"]), "", "", "", $id) : "");
				echo "<th><a href='$root' id='$id'>" . h($db) . "</a>";
				$collation = h(db_collation($db, $collations));
				echo "<td>" . (support("database") ? "<a href='$root" . ($scheme ? "&amp;ns=" : "") . "&amp;database=' title='" . lang(65) . "'>$collation</a>" : $collation);
				echo "<td align='right'><a href='$root&amp;schema=' id='tables-" . h($db) . "' title='" . lang(68) . "'>" . ($_GET["dbsize"] ? $tables : "?") . "</a>";
				echo "<td align='right' id='size-" . h($db) . "'>" . ($_GET["dbsize"] ? db_size($db) : "?");
				echo "\n";
			}

			echo "</table>\n";
			echo (support("database")
				? "<div class='footer'><div>\n"
					. "<fieldset><legend>" . lang(129) . " <span id='selected'></span></legend><div>\n"
					. input_hidden("all") . script("qsl('input').onclick = function () { selectCount('selected', formChecked(this, /^db/)); };") // used by trCheck()
					. "<input type='submit' name='drop' value='" . lang(130) . "'>" . confirm() . "\n"
					. "</div></fieldset>\n"
					. "</div></div>\n"
				: ""
			);
			echo input_token();
			echo "</form>\n";
			echo script("tableCheck();");
		}

		if (!empty(adminer()->plugins)) {
			echo "<div class='plugins'>\n";
			echo "<h3>" . lang(131) . "</h3>\n<ul>\n";
			foreach (adminer()->plugins as $plugin) {
				$description = (method_exists($plugin, 'description') ? $plugin->description() : "");
				if (!$description) {
					$reflection = new \ReflectionObject($plugin);
					if (preg_match('~^/[\s*]+(.+)~', $reflection->getDocComment(), $match)) {
						$description = $match[1];
					}
				}
				$screenshot = (method_exists($plugin, 'screenshot') ? $plugin->screenshot() : "");
				echo "<li><b>" . get_class($plugin) . "</b>"
					. h($description ? ": $description" : "")
					. ($screenshot ? " (<a href='" . h($screenshot) . "'" . target_blank() . ">" . lang(132) . "</a>)" : "")
					. "\n"
				;
			}
			echo "</ul>\n";
			adminer()->pluginsLinks();
			echo "</div>\n";
		}
	}

	page_footer("db");
	exit;
}

if (support("scheme")) {
	if (DB != "" && $_GET["ns"] !== "") {
		if (!isset($_GET["ns"])) {
			redirect(preg_replace('~ns=[^&]*&~', '', ME) . "ns=" . get_schema());
		}
		if (!set_schema($_GET["ns"])) {
			header("HTTP/1.1 404 Not Found");
			page_header(lang(77) . ": " . h($_GET["ns"]), lang(133), true);
			page_footer("ns");
			exit;
		}
	}
}


adminer()->afterConnect();

?>
<?php
class TmpFile {
	/** @var resource */ private $handler;
	/** @visibility protected(set) */ public int $size;

	function __construct() {
		$this->handler = tmpfile();
	}

	function write(string $contents): void {
		$this->size += strlen($contents);
		fwrite($this->handler, $contents);
	}

	function send(): void {
		fseek($this->handler, 0);
		fpassthru($this->handler);
		fclose($this->handler);
	}
}


if (isset($_GET["select"]) && ($_POST["edit"] || $_POST["clone"]) && !$_POST["save"]) {
	$_GET["edit"] = $_GET["select"];
}
// this is matched by compile.php
if (isset($_GET["callf"])) {
	$_GET["call"] = $_GET["callf"];
}
if (isset($_GET["function"])) {
	$_GET["procedure"] = $_GET["function"];
}

if (isset($_GET["download"])) {
	?>
<?php
$TABLE = $_GET["download"];
$fields = fields($TABLE);
header("Content-Type: application/octet-stream");
header("Content-Disposition: attachment; filename=" . friendly_url("$TABLE-" . implode("_", $_GET["where"])) . "." . friendly_url($_GET["field"]));
$select = array(idf_escape($_GET["field"]));
$result = driver()->select($TABLE, $select, array(where($_GET, $fields)), $select);
$row = ($result ? $result->fetch_row() : array());
echo driver()->value($row[0], $fields[$_GET["field"]]);
exit; // don't output footer

} elseif (isset($_GET["table"])) {
	?>
<?php
$TABLE = $_GET["table"];
$fields = fields($TABLE);
if (!$fields) {
	$error = error() ?: lang(9);
}
$table_status = table_status1($TABLE);
$name = adminer()->tableName($table_status);

page_header(($fields && is_view($table_status) ? $table_status['Engine'] == 'materialized view' ? lang(134) : lang(135) : lang(136)) . ": " . ($name != "" ? $name : h($TABLE)), $error);

$rights = array();
foreach ($fields as $key => $field) {
	$rights += $field["privileges"];
}
adminer()->selectLinks($table_status, (isset($rights["insert"]) || !support("table") ? "" : null));

$comment = $table_status["Comment"];
if ($comment != "") {
	echo "<p class='nowrap'>" . lang(48) . ": " . h($comment) . "\n";
}

if ($fields) {
	adminer()->tableStructurePrint($fields, $table_status);
}

/** Print links to tables
* @param list<string> $tables
*/
function tables_links(array $tables): void {
	echo "<ul>\n";
	foreach ($tables as $table) {
		echo "<li><a href='" . h(ME . "table=" . urlencode($table)) . "'>" . h($table) . "</a>";
	}
	echo "</ul>\n";
}

$inherits = driver()->inheritsFrom($TABLE);
if ($inherits) {
	echo "<h3>" . lang(137) . "</h3>\n";
	tables_links($inherits);
}

if (support("indexes") && driver()->supportsIndex($table_status)) {
	echo "<h3 id='indexes'>" . lang(138) . "</h3>\n";
	$indexes = indexes($TABLE);
	if ($indexes) {
		adminer()->tableIndexesPrint($indexes, $table_status);
	}
	echo '<p class="links"><a href="' . h(ME) . 'indexes=' . urlencode($TABLE) . '">' . lang(139) . "</a>\n";
}

if (!is_view($table_status)) {
	if (fk_support($table_status)) {
		echo "<h3 id='foreign-keys'>" . lang(103) . "</h3>\n";
		$foreign_keys = foreign_keys($TABLE);
		if ($foreign_keys) {
			echo "<table>\n";
			echo "<thead><tr><th>" . lang(140) . "<td>" . lang(141) . "<td>" . lang(106) . "<td>" . lang(105) . "<td></thead>\n";
			foreach ($foreign_keys as $name => $foreign_key) {
				echo "<tr title='" . h($name) . "'>";
				echo "<th><i>" . implode("</i>, <i>", array_map('Adminer\h', $foreign_key["source"])) . "</i>";
				$link = ($foreign_key["db"] != ""
					? preg_replace('~db=[^&]*~', "db=" . urlencode($foreign_key["db"]), ME)
					: ($foreign_key["ns"] != "" ? preg_replace('~ns=[^&]*~', "ns=" . urlencode($foreign_key["ns"]), ME) : ME)
				);
				echo "<td><a href='" . h($link . "table=" . urlencode($foreign_key["table"])) . "'>"
					. ($foreign_key["db"] != "" && $foreign_key["db"] != DB ? "<b>" . h($foreign_key["db"]) . "</b>." : "")
					. ($foreign_key["ns"] != "" && $foreign_key["ns"] != $_GET["ns"] ? "<b>" . h($foreign_key["ns"]) . "</b>." : "")
					. h($foreign_key["table"])
					. "</a>"
				;
				echo "(<i>" . implode("</i>, <i>", array_map('Adminer\h', $foreign_key["target"])) . "</i>)";
				echo "<td>" . h($foreign_key["on_delete"]);
				echo "<td>" . h($foreign_key["on_update"]);
				echo '<td><a href="' . h(ME . 'foreign=' . urlencode($TABLE) . '&name=' . urlencode($name)) . '">' . lang(142) . '</a>';
				echo "\n";
			}
			echo "</table>\n";
		}
		echo '<p class="links"><a href="' . h(ME) . 'foreign=' . urlencode($TABLE) . '">' . lang(143) . "</a>\n";
	}

	if (support("check")) {
		echo "<h3 id='checks'>" . lang(144) . "</h3>\n";
		$check_constraints = driver()->checkConstraints($TABLE);
		if ($check_constraints) {
			echo "<table>\n";
			foreach ($check_constraints as $key => $val) {
				echo "<tr title='" . h($key) . "'>";
				echo "<td><code class='jush-" . JUSH . "'>" . h($val);
				echo "<td><a href='" . h(ME . 'check=' . urlencode($TABLE) . '&name=' . urlencode($key)) . "'>" . lang(142) . "</a>";
				echo "\n";
			}
			echo "</table>\n";
		}
		echo '<p class="links"><a href="' . h(ME) . 'check=' . urlencode($TABLE) . '">' . lang(145) . "</a>\n";
	}
}

if (support(is_view($table_status) ? "view_trigger" : "trigger")) {
	echo "<h3 id='triggers'>" . lang(146) . "</h3>\n";
	$triggers = triggers($TABLE);
	if ($triggers) {
		echo "<table>\n";
		foreach ($triggers as $key => $val) {
			echo "<tr valign='top'><td>" . h($val[0]) . "<td>" . h($val[1]) . "<th>" . h($key) . "<td><a href='" . h(ME . 'trigger=' . urlencode($TABLE) . '&name=' . urlencode($key)) . "'>" . lang(142) . "</a>\n";
		}
		echo "</table>\n";
	}
	echo '<p class="links"><a href="' . h(ME) . 'trigger=' . urlencode($TABLE) . '">' . lang(147) . "</a>\n";
}

$inherited = driver()->inheritedTables($TABLE);
if ($inherited) {
	echo "<h3 id='partitions'>" . lang(148) . "</h3>\n";
	$partition = driver()->partitionsInfo($TABLE);
	if ($partition) {
		echo "<p><code class='jush-" . JUSH . "'>BY " . h("$partition[partition_by]($partition[partition])") . "</code>\n";
	}
	tables_links($inherited);
}

} elseif (isset($_GET["schema"])) {
	?>
<?php
page_header(lang(68), "", array(), h(DB . ($_GET["ns"] ? ".$_GET[ns]" : "")));

/** @var array{float, float}[] */
$table_pos = array();
$table_pos_js = array();
$SCHEMA = ($_GET["schema"] ?: $_COOKIE["adminer_schema-" . str_replace(".", "_", DB)]); // $_COOKIE["adminer_schema"] was used before 3.2.0 //! ':' in table name
preg_match_all('~([^:]+):([-0-9.]+)x([-0-9.]+)(_|$)~', $SCHEMA, $matches, PREG_SET_ORDER);
foreach ($matches as $i => $match) {
	$table_pos[$match[1]] = array($match[2], $match[3]);
	$table_pos_js[] = "\n\t'" . js_escape($match[1]) . "': [ $match[2], $match[3] ]";
}

$top = 0;
$base_left = -1;
/** @var array{fields:Field[], pos:array{float, float}, references:string[][][]}[] */
$schema = array(); // table => array("fields" => array(name => field), "pos" => array(top, left), "references" => array(table => array(left => array(source, target))))
$referenced = array(); // target_table => array(table => array(left => target_column))
/** @var array<numeric-string, bool> */
$lefts = array();
$all_fields = driver()->allFields();
foreach (table_status('', true) as $table => $table_status) {
	if (is_view($table_status)) {
		continue;
	}
	$pos = 0;
	$schema[$table]["fields"] = array();
	foreach ($all_fields[$table] as $field) {
		$pos += 1.25;
		$field["pos"] = $pos;
		$schema[$table]["fields"][$field["field"]] = $field;
	}
	$schema[$table]["pos"] = ($table_pos[$table] ?: array($top, 0));
	foreach (adminer()->foreignKeys($table) as $val) {
		if (!$val["db"]) {
			$left = $base_left;
			if (idx($table_pos[$table], 1) || idx($table_pos[$val["table"]], 1)) {
				$left = min(idx($table_pos[$table], 1, 0), idx($table_pos[$val["table"]], 1, 0)) - 1;
			} else {
				$base_left -= .1;
			}
			while ($lefts[(string) $left]) {
				// find free $left
				$left -= .0001;
			}
			$schema[$table]["references"][$val["table"]][(string) $left] = array($val["source"], $val["target"]);
			$referenced[$val["table"]][$table][(string) $left] = $val["target"];
			$lefts[(string) $left] = true;
		}
	}
	$top = max($top, $schema[$table]["pos"][0] + 2.5 + $pos);
}

?>
<div id="schema" style="height: <?php echo $top; ?>em;">
<script<?php echo nonce(); ?>>
qs('#schema').onselectstart = () => false;
const tablePos = {<?php echo implode(",", $table_pos_js) . "\n"; ?>};
const em = qs('#schema').offsetHeight / <?php echo $top; ?>;
document.onmousemove = schemaMousemove;
document.onmouseup = partialArg(schemaMouseup, '<?php echo js_escape(DB); ?>');
</script>
<?php
foreach ($schema as $name => $table) {
	echo "<div class='table' style='top: " . $table["pos"][0] . "em; left: " . $table["pos"][1] . "em;'>";
	echo '<a href="' . h(ME) . 'table=' . urlencode($name) . '"><b>' . h($name) . "</b></a>";
	echo script("qsl('div').onmousedown = schemaMousedown;");

	foreach ($table["fields"] as $field) {
		$val = '<span' . type_class($field["type"]) . ' title="' . h($field["type"] . ($field["length"] ? "($field[length])" : "") . ($field["null"] ? " NULL" : '')) . '">' . h($field["field"]) . '</span>';
		echo "<br>" . ($field["primary"] ? "<i>$val</i>" : $val);
	}

	foreach ((array) $table["references"] as $target_name => $refs) {
		foreach ($refs as $left => $ref) {
			$left1 = $left - idx($table_pos[$name], 1);
			$i = 0;
			foreach ($ref[0] as $source) {
				echo "\n<div class='references' title='" . h($target_name) . "' id='refs$left-" . ($i++) . "' style='left: $left1" . "em; top: " . $table["fields"][$source]["pos"] . "em; padding-top: .5em;'>"
					. "<div style='border-top: 1px solid gray; width: " . (-$left1) . "em;'></div></div>"
				;
			}
		}
	}

	foreach ((array) $referenced[$name] as $target_name => $refs) {
		foreach ($refs as $left => $columns) {
			$left1 = $left - idx($table_pos[$name], 1);
			$i = 0;
			foreach ($columns as $target) {
				echo "\n<div class='references arrow' title='" . h($target_name) . "' id='refd$left-" . ($i++) . "' style='left: $left1" . "em; top: " . $table["fields"][$target]["pos"] . "em;'>"
					. "<div style='height: .5em; border-bottom: 1px solid gray; width: " . (-$left1) . "em;'></div>"
					. "</div>"
				;
			}
		}
	}

	echo "\n</div>\n";
}

foreach ($schema as $name => $table) {
	foreach ((array) $table["references"] as $target_name => $refs) {
		foreach ($refs as $left => $ref) {
			$min_pos = $top;
			$max_pos = -10;
			foreach ($ref[0] as $key => $source) {
				$pos1 = $table["pos"][0] + $table["fields"][$source]["pos"];
				$pos2 = $schema[$target_name]["pos"][0] + $schema[$target_name]["fields"][$ref[1][$key]]["pos"];
				$min_pos = min($min_pos, $pos1, $pos2);
				$max_pos = max($max_pos, $pos1, $pos2);
			}
			echo "<div class='references' id='refl$left' style='left: $left" . "em; top: $min_pos" . "em; padding: .5em 0;'><div style='border-right: 1px solid gray; margin-top: 1px; height: " . ($max_pos - $min_pos) . "em;'></div></div>\n";
		}
	}
}
?>
</div>
<p class="links"><a href="<?php echo h(ME . "schema=" . urlencode($SCHEMA)); ?>" id="schema-link"><?php echo lang(149); ?></a>
<?php
} elseif (isset($_GET["dump"])) {
	?>
<?php
$TABLE = $_GET["dump"];

if ($_POST && !$error) {
	save_settings(
		array_intersect_key($_POST, array_flip(array("output", "format", "db_style", "types", "routines", "events", "table_style", "auto_increment", "triggers", "data_style"))),
		"adminer_export"
	);
	$tables = array_flip((array) $_POST["tables"]) + array_flip((array) $_POST["data"]);
	$ext = dump_headers(
		(count($tables) == 1 ? key($tables) : DB),
		(DB == "" || count($tables) > 1)
	);
	$is_sql = preg_match('~sql~', $_POST["format"]);

	if ($is_sql) {
		echo "-- Adminer " . VERSION . " " . get_driver(DRIVER) . " " . str_replace("\n", " ", connection()->server_info) . " dump\n\n";
		if (JUSH == "sql") {
			echo "SET NAMES utf8;
SET time_zone = '+00:00';
SET foreign_key_checks = 0;
" . ($_POST["data_style"] ? "SET sql_mode = 'NO_AUTO_VALUE_ON_ZERO';
" : "") . "
";
			connection()->query("SET time_zone = '+00:00'");
			connection()->query("SET sql_mode = ''");
		}
	}

	$style = $_POST["db_style"];
	$databases = array(DB);
	if (DB == "") {
		$databases = $_POST["databases"];
		if (is_string($databases)) {
			$databases = explode("\n", rtrim(str_replace("\r", "", $databases), "\n"));
		}
	}

	foreach ((array) $databases as $db) {
		adminer()->dumpDatabase($db);
		if (connection()->select_db($db)) {
			if ($is_sql) {
				if ($style) {
					echo use_sql($db, $style) . ";\n\n";
				}
				$out = "";

				if ($_POST["types"]) {
					foreach (types() as $id => $type) {
						$enums = type_values($id);
						if ($enums) {
							$out .= ($style != 'DROP+CREATE' ? "DROP TYPE IF EXISTS " . idf_escape($type) . ";;\n" : "") . "CREATE TYPE " . idf_escape($type) . " AS ENUM ($enums);\n\n";
						} else {
							//! https://github.com/postgres/postgres/blob/REL_17_4/src/bin/pg_dump/pg_dump.c#L10846
							$out .= "-- Could not export type $type\n\n";
						}
					}
				}

				if ($_POST["routines"]) {
					foreach (routines() as $row) {
						$name = $row["ROUTINE_NAME"];
						$routine = $row["ROUTINE_TYPE"];
						$create = create_routine($routine, array("name" => $name) + routine($row["SPECIFIC_NAME"], $routine));
						set_utf8mb4($create);
						$out .= ($style != 'DROP+CREATE' ? "DROP $routine IF EXISTS " . idf_escape($name) . ";;\n" : "") . "$create;\n\n";
					}
				}

				if ($_POST["events"]) {
					foreach (get_rows("SHOW EVENTS", null, "-- ") as $row) {
						$create = remove_definer(get_val("SHOW CREATE EVENT " . idf_escape($row["Name"]), 3));
						set_utf8mb4($create);
						$out .= ($style != 'DROP+CREATE' ? "DROP EVENT IF EXISTS " . idf_escape($row["Name"]) . ";;\n" : "") . "$create;;\n\n";
					}
				}

				echo ($out && JUSH == 'sql' ? "DELIMITER ;;\n\n$out" . "DELIMITER ;\n\n" : $out);
			}

			if ($_POST["table_style"] || $_POST["data_style"]) {
				$views = array();
				foreach (table_status('', true) as $name => $table_status) {
					$table = (DB == "" || in_array($name, (array) $_POST["tables"]));
					$data = (DB == "" || in_array($name, (array) $_POST["data"]));
					if ($table || $data) {
						$tmp_file = null;
						if ($ext == "tar") {
							$tmp_file = new TmpFile;
							ob_start(array($tmp_file, 'write'), 1e5);
						}

						adminer()->dumpTable($name, ($table ? $_POST["table_style"] : ""), (is_view($table_status) ? 2 : 0));
						if (is_view($table_status)) {
							$views[] = $name;
						} elseif ($data) {
							$fields = fields($name);
							adminer()->dumpData($name, $_POST["data_style"], "SELECT *" . convert_fields($fields, $fields) . " FROM " . table($name));
						}
						if ($is_sql && $_POST["triggers"] && $table && ($triggers = trigger_sql($name))) {
							echo "\nDELIMITER ;;\n$triggers\nDELIMITER ;\n";
						}

						if ($ext == "tar") {
							ob_end_flush();
							tar_file((DB != "" ? "" : "$db/") . "$name.csv", $tmp_file);
						} elseif ($is_sql) {
							echo "\n";
						}
					}
				}

				// add FKs after creating tables (except in MySQL which uses SET FOREIGN_KEY_CHECKS=0)
				if (function_exists('Adminer\foreign_keys_sql')) {
					foreach (table_status('', true) as $name => $table_status) {
						$table = (DB == "" || in_array($name, (array) $_POST["tables"]));
						if ($table && !is_view($table_status)) {
							echo foreign_keys_sql($name);
						}
					}
				}

				foreach ($views as $view) {
					adminer()->dumpTable($view, $_POST["table_style"], 1);
				}

				if ($ext == "tar") {
					echo pack("x512");
				}
			}
		}
	}

	adminer()->dumpFooter();
	exit;
}

page_header(lang(74), $error, ($_GET["export"] != "" ? array("table" => $_GET["export"]) : array()), h(DB));
?>

<form action="" method="post">
<table class="layout">
<?php
$db_style = array('', 'USE', 'DROP+CREATE', 'CREATE');
$table_style = array('', 'DROP+CREATE', 'CREATE');
$data_style = array('', 'TRUNCATE+INSERT', 'INSERT');
if (JUSH == "sql") { //! use insertUpdate() in all drivers
	$data_style[] = 'INSERT+UPDATE';
}
$row = get_settings("adminer_export");
if (!$row) {
	$row = array("output" => "text", "format" => "sql", "db_style" => (DB != "" ? "" : "CREATE"), "table_style" => "DROP+CREATE", "data_style" => "INSERT");
}
if (!isset($row["events"])) { // backwards compatibility
	$row["routines"] = $row["events"] = ($_GET["dump"] == "");
	$row["triggers"] = $row["table_style"];
}

echo "<tr><th>" . lang(150) . "<td>" . html_radios("output", adminer()->dumpOutput(), $row["output"]) . "\n";

echo "<tr><th>" . lang(151) . "<td>" . html_radios("format", adminer()->dumpFormat(), $row["format"]) . "\n";

echo (JUSH == "sqlite" ? "" : "<tr><th>" . lang(35) . "<td>" . html_select('db_style', $db_style, $row["db_style"])
	. (support("type") ? checkbox("types", 1, $row["types"], lang(6)) : "")
	. (support("routine") ? checkbox("routines", 1, $row["routines"], lang(70)) : "")
	. (support("event") ? checkbox("events", 1, $row["events"], lang(72)) : "")
);

echo "<tr><th>" . lang(126) . "<td>" . html_select('table_style', $table_style, $row["table_style"])
	. checkbox("auto_increment", 1, $row["auto_increment"], lang(49))
	. (support("trigger") ? checkbox("triggers", 1, $row["triggers"], lang(146)) : "")
;

echo "<tr><th>" . lang(152) . "<td>" . html_select('data_style', $data_style, $row["data_style"]);
?>
</table>
<p><input type="submit" value="<?php echo lang(74); ?>">
<?php echo input_token(); ?>

<table>
<?php
echo script("qsl('table').onclick = dumpClick;");
$prefixes = array();
if (DB != "") {
	$checked = ($TABLE != "" ? "" : " checked");
	echo "<thead><tr>";
	echo "<th style='text-align: left;'><label class='block'><input type='checkbox' id='check-tables'$checked>" . lang(126) . "</label>" . script("qs('#check-tables').onclick = partial(formCheck, /^tables\\[/);", "");
	echo "<th style='text-align: right;'><label class='block'>" . lang(152) . "<input type='checkbox' id='check-data'$checked></label>" . script("qs('#check-data').onclick = partial(formCheck, /^data\\[/);", "");
	echo "</thead>\n";

	$views = "";
	$tables_list = tables_list();
	foreach ($tables_list as $name => $type) {
		$prefix = preg_replace('~_.*~', '', $name);
		$checked = ($TABLE == "" || $TABLE == (substr($TABLE, -1) == "%" ? "$prefix%" : $name)); //! % may be part of table name
		$print = "<tr><td>" . checkbox("tables[]", $name, $checked, $name, "", "block");
		if ($type !== null && !preg_match('~table~i', $type)) {
			$views .= "$print\n";
		} else {
			echo "$print<td align='right'><label class='block'><span id='Rows-" . h($name) . "'></span>" . checkbox("data[]", $name, $checked) . "</label>\n";
		}
		$prefixes[$prefix]++;
	}
	echo $views;

	if ($tables_list) {
		echo script("ajaxSetHtml('" . js_escape(ME) . "script=db');");
	}

} else {
	echo "<thead><tr><th style='text-align: left;'>";
	echo "<label class='block'><input type='checkbox' id='check-databases'" . ($TABLE == "" ? " checked" : "") . ">" . lang(35) . "</label>";
	echo script("qs('#check-databases').onclick = partial(formCheck, /^databases\\[/);", "");
	echo "</thead>\n";
	$databases = adminer()->databases();
	if ($databases) {
		foreach ($databases as $db) {
			if (!information_schema($db)) {
				$prefix = preg_replace('~_.*~', '', $db);
				echo "<tr><td>" . checkbox("databases[]", $db, $TABLE == "" || $TABLE == "$prefix%", $db, "", "block") . "\n";
				$prefixes[$prefix]++;
			}
		}
	} else {
		echo "<tr><td><textarea name='databases' rows='10' cols='20'></textarea>";
	}
}
?>
</table>
</form>
<?php
$first = true;
foreach ($prefixes as $key => $val) {
	if ($key != "" && $val > 1) {
		echo ($first ? "<p>" : " ") . "<a href='" . h(ME) . "dump=" . urlencode("$key%") . "'>" . h($key) . "</a>";
		$first = false;
	}
}

} elseif (isset($_GET["privileges"])) {
	?>
<?php
page_header(lang(69));

echo '<p class="links"><a href="' . h(ME) . 'user=">' . lang(153) . "</a>";

$result = connection()->query("SELECT User, Host FROM mysql." . (DB == "" ? "user" : "db WHERE " . q(DB) . " LIKE Db") . " ORDER BY Host, User");
$grant = $result;
if (!$result) {
	// list logged user, information_schema.USER_PRIVILEGES lists just the current user too
	$result = connection()->query("SELECT SUBSTRING_INDEX(CURRENT_USER, '@', 1) AS User, SUBSTRING_INDEX(CURRENT_USER, '@', -1) AS Host");
}

echo "<form action=''><p>\n";
hidden_fields_get();
echo input_hidden("db", DB);
echo ($grant ? "" : input_hidden("grant"));
echo "<table class='odds'>\n";
echo "<thead><tr><th>" . lang(33) . "<th>" . lang(32) . "<th></thead>\n";

while ($row = $result->fetch_assoc()) {
	echo '<tr><td>' . h($row["User"]) . "<td>" . h($row["Host"]) . '<td><a href="' . h(ME . 'user=' . urlencode($row["User"]) . '&host=' . urlencode($row["Host"])) . '">' . lang(10) . "</a>\n";
}

if (!$grant || DB != "") {
	echo "<tr><td><input name='user' autocapitalize='off'><td><input name='host' value='localhost' autocapitalize='off'><td><input type='submit' value='" . lang(10) . "'>\n";
}

echo "</table>\n";
echo "</form>\n";

} elseif (isset($_GET["sql"])) {
	?>
<?php
if (!$error && $_POST["export"]) {
	save_settings(array("output" => $_POST["output"], "format" => $_POST["format"]), "adminer_import");
	dump_headers("sql");
	if ($_POST["format"] == "sql") {
		echo "$_POST[query]\n";
	} else {
		adminer()->dumpTable("", "");
		adminer()->dumpData("", "table", $_POST["query"]);
		adminer()->dumpFooter();
	}
	exit;
}

restart_session();
$history_all = &get_session("queries");
$history = &$history_all[DB];
if (!$error && $_POST["clear"]) {
	$history = array();
	redirect(remove_from_uri("history"));
}
stop_session();

page_header((isset($_GET["import"]) ? lang(73) : lang(62)), $error);
$line_comment = '--' . (JUSH == 'sql' ? ' ' : '');

if (!$error && $_POST) {
	$fp = false;
	if (!isset($_GET["import"])) {
		$query = $_POST["query"];
	} elseif ($_POST["webfile"]) {
		$sql_file_path = adminer()->importServerPath();
		$fp = @fopen((file_exists($sql_file_path)
			? $sql_file_path
			: "compress.zlib://$sql_file_path.gz"
		), "rb");
		$query = ($fp ? fread($fp, 1e6) : false);
	} else {
		$query = get_file("sql_file", true, ";");
	}

	if (is_string($query)) { // get_file() returns error as number, fread() as false
		if (function_exists('memory_get_usage') && ($memory_limit = ini_bytes("memory_limit")) != "-1") {
			@ini_set("memory_limit", max($memory_limit, strval(2 * strlen($query) + memory_get_usage() + 8e6))); // @ - may be disabled, 2 - substr and trim, 8e6 - other variables
		}

		if ($query != "" && strlen($query) < 1e6) { // don't add big queries
			$q = $query . (preg_match("~;[ \t\r\n]*\$~", $query) ? "" : ";"); //! doesn't work with DELIMITER |
			if (!$history || first(end($history)) != $q) { // no repeated queries
				restart_session();
				$history[] = array($q, time()); //! add elapsed time
				set_session("queries", $history_all); // required because reference is unlinked by stop_session()
				stop_session();
			}
		}

		$space = "(?:\\s|/\\*[\s\S]*?\\*/|(?:#|$line_comment)[^\n]*\n?|--\r?\n)";
		$delimiter = ";";
		$offset = 0;
		$empty = true;
		$connection2 = connect(); // connection for exploring indexes and EXPLAIN (to not replace FOUND_ROWS()) //! PDO - silent error
		if ($connection2 && DB != "") {
			$connection2->select_db(DB);
			if ($_GET["ns"] != "") {
				set_schema($_GET["ns"], $connection2);
			}
		}
		$commands = 0;
		$errors = array();
		$parse = '[\'"' . (JUSH == "sql" ? '`#' : (JUSH == "sqlite" ? '`[' : (JUSH == "mssql" ? '[' : ''))) . ']|/\*|' . $line_comment . '|$' . (JUSH == "pgsql" ? '|\$([a-zA-Z]\w*)?\$' : '');
		$total_start = microtime(true);
		$adminer_export = get_settings("adminer_import"); // this doesn't offer SQL export so we match the import/export style at select

		while ($query != "") {
			if (!$offset && preg_match("~^$space*+DELIMITER\\s+(\\S+)~i", $query, $match)) {
				$delimiter = preg_quote($match[1]);
				$query = substr($query, strlen($match[0]));
			} elseif (!$offset && JUSH == 'pgsql' && preg_match("~^($space*+COPY\\s+)[^;]+\\s+FROM\\s+stdin;~i", $query, $match)) {
				$delimiter = "\n\\\\\\.\r?\n";
				$offset = strlen($match[0]);
			} else {
				preg_match("($delimiter\\s*|$parse)", $query, $match, PREG_OFFSET_CAPTURE, $offset); // always matches
				list($found, $pos) = $match[0];
				if (!$found && $fp && !feof($fp)) {
					$query .= fread($fp, 1e5);
				} else {
					if (!$found && rtrim($query) == "") {
						break;
					}
					$offset = $pos + strlen($found);

					if ($found && !preg_match("(^$delimiter)", $found)) { // find matching quote or comment end
						$c_style_escapes = driver()->hasCStyleEscapes() || (JUSH == "pgsql" && ($pos > 0 && strtolower($query[$pos - 1]) == "e"));

						$pattern =
							($found == '/*' ? '\*/' :
							($found == '[' ? ']' :
							(preg_match("~^$line_comment|^#~", $found) ? "\n" :
							preg_quote($found) . ($c_style_escapes ? '|\\\\.' : ''))))
						;

						while (preg_match("($pattern|\$)s", $query, $match, PREG_OFFSET_CAPTURE, $offset)) {
							$s = $match[0][0];
							if (!$s && $fp && !feof($fp)) {
								$query .= fread($fp, 1e5);
							} else {
								$offset = $match[0][1] + strlen($s);
								if (!$s || $s[0] != "\\") {
									break;
								}
							}
						}

					} else { // end of a query
						$empty = false;
						$q = substr($query, 0, $pos + ($delimiter[0] == "\n" ? 3 : 0)); // 3 - pass "\n\\." to PostgreSQL COPY
						$commands++;
						$print = "<pre id='sql-$commands'><code class='jush-" . JUSH . "'>" . adminer()->sqlCommandQuery($q) . "</code></pre>\n";
						if (JUSH == "sqlite" && preg_match("~^$space*+ATTACH\\b~i", $q, $match)) {
							// PHP doesn't support setting SQLITE_LIMIT_ATTACHED
							echo $print;
							echo "<p class='error'>" . lang(154) . "\n";
							$errors[] = " <a href='#sql-$commands'>$commands</a>";
							if ($_POST["error_stops"]) {
								break;
							}
						} else {
							if (!$_POST["only_errors"]) {
								echo $print;
								ob_flush();
								flush(); // can take a long time - show the running query
							}
							$start = microtime(true);
							//! don't allow changing of character_set_results, convert encoding of displayed query
							if (connection()->multi_query($q) && $connection2 && preg_match("~^$space*+USE\\b~i", $q)) {
								$connection2->query($q);
							}

							do {
								$result = connection()->store_result();

								if (connection()->error) {
									echo ($_POST["only_errors"] ? $print : "");
									echo "<p class='error'>" . lang(155) . (connection()->errno ? " (" . connection()->errno . ")" : "") . ": " . error() . "\n";
									$errors[] = " <a href='#sql-$commands'>$commands</a>";
									if ($_POST["error_stops"]) {
										break 2;
									}

								} else {
									$time = " <span class='time'>(" . format_time($start) . ")</span>"
										. (strlen($q) < 1000 ? " <a href='" . h(ME) . "sql=" . urlencode(trim($q)) . "'>" . lang(10) . "</a>" : "") // 1000 - maximum length of encoded URL in IE is 2083 characters
									;
									$affected = connection()->affected_rows; // getting warnings overwrites this
									$warnings = ($_POST["only_errors"] ? "" : driver()->warnings());
									$warnings_id = "warnings-$commands";
									if ($warnings) {
										$time .= ", <a href='#$warnings_id'>" . lang(44) . "</a>" . script("qsl('a').onclick = partial(toggle, '$warnings_id');", "");
									}
									$explain = null;
									$orgtables = null;
									$explain_id = "explain-$commands";
									if (is_object($result)) {
										$limit = $_POST["limit"];
										$orgtables = print_select_result($result, $connection2, array(), $limit);
										if (!$_POST["only_errors"]) {
											echo "<form action='' method='post'>\n";
											$num_rows = $result->num_rows;
											echo "<p class='sql-footer'>" . ($num_rows ? ($limit && $num_rows > $limit ? lang(156, $limit) : "") . lang(157, $num_rows) : "");
											echo $time;
											if ($connection2 && preg_match("~^($space|\\()*+SELECT\\b~i", $q) && ($explain = explain($connection2, $q))) {
												echo ", <a href='#$explain_id'>Explain</a>" . script("qsl('a').onclick = partial(toggle, '$explain_id');", "");
											}
											$id = "export-$commands";
											echo ", <a href='#$id'>" . lang(74) . "</a>" . script("qsl('a').onclick = partial(toggle, '$id');", "") . "<span id='$id' class='hidden'>: "
												. html_select("output", adminer()->dumpOutput(), $adminer_export["output"]) . " "
												. html_select("format", adminer()->dumpFormat(), $adminer_export["format"])
												. input_hidden("query", $q)
												. "<input type='submit' name='export' value='" . lang(74) . "'>" . input_token() . "</span>\n"
												. "</form>\n"
											;
										}

									} else {
										if (preg_match("~^$space*+(CREATE|DROP|ALTER)$space++(DATABASE|SCHEMA)\\b~i", $q)) {
											restart_session();
											set_session("dbs", null); // clear cache
											stop_session();
										}
										if (!$_POST["only_errors"]) {
											echo "<p class='message' title='" . h(connection()->info) . "'>" . lang(158, $affected) . "$time\n";
										}
									}
									echo ($warnings ? "<div id='$warnings_id' class='hidden'>\n$warnings</div>\n" : "");
									if ($explain) {
										echo "<div id='$explain_id' class='hidden explain'>\n";
										print_select_result($explain, $connection2, $orgtables);
										echo "</div>\n";
									}
								}

								$start = microtime(true);
							} while (connection()->next_result());
						}

						$query = substr($query, $offset);
						$offset = 0;
					}

				}
			}
		}

		if ($empty) {
			echo "<p class='message'>" . lang(159) . "\n";
		} elseif ($_POST["only_errors"]) {
			echo "<p class='message'>" . lang(160, $commands - count($errors));
			echo " <span class='time'>(" . format_time($total_start) . ")</span>\n";
		} elseif ($errors && $commands > 1) {
			echo "<p class='error'>" . lang(155) . ": " . implode("", $errors) . "\n";
		}
		//! MS SQL - SET SHOWPLAN_ALL OFF

	} else {
		echo "<p class='error'>" . upload_error($query) . "\n";
	}
}
?>

<form action="" method="post" enctype="multipart/form-data" id="form">
<?php
$execute = "<input type='submit' value='" . lang(161) . "' title='Ctrl+Enter'>";
if (!isset($_GET["import"])) {
	$q = $_GET["sql"]; // overwrite $q from if ($_POST) to save memory
	if ($_POST) {
		$q = $_POST["query"];
	} elseif ($_GET["history"] == "all") {
		$q = $history;
	} elseif ($_GET["history"] != "") {
		$q = idx($history[$_GET["history"]], 0);
	}
	echo "<p>";
	textarea("query", $q, 20);
	echo script(($_POST ? "" : "qs('textarea').focus();\n") . "qs('#form').onsubmit = partial(sqlSubmit, qs('#form'), '" . js_escape(remove_from_uri("sql|limit|error_stops|only_errors|history")) . "');");
	echo "<p>";
	adminer()->sqlPrintAfter();
	echo "$execute\n";
	echo lang(162) . ": <input type='number' name='limit' class='size' value='" . h($_POST ? $_POST["limit"] : $_GET["limit"]) . "'>\n";

} else {
	echo "<fieldset><legend>" . lang(163) . "</legend><div>";
	$gz = (extension_loaded("zlib") ? "[.gz]" : "");
	$max_file_uploads = "max_file_uploads";
	$max_file_uploads_value = ini_get($max_file_uploads);
	echo (ini_bool("file_uploads")
		? "SQL$gz (&lt; " . ini_get("upload_max_filesize") . "B): <input type='file' name='sql_file[]' multiple>\n" // ignore post_max_size because it is for all form fields together and bytes computing would be necessary
			. script("qsl('input').onchange = partialArg(fileChange, $max_file_uploads_value, '" . lang(164, "$max_file_uploads = $max_file_uploads_value") . "')") . $execute
		: lang(165)
	);
	echo "</div></fieldset>\n";
	$importServerPath = adminer()->importServerPath();
	if ($importServerPath) {
		echo "<fieldset><legend>" . lang(166) . "</legend><div>";
		echo lang(167, "<code>" . h($importServerPath) . "$gz</code>");
		echo ' <input type="submit" name="webfile" value="' . lang(168) . '">';
		echo "</div></fieldset>\n";
	}
	echo "<p>";
}

echo checkbox("error_stops", 1, ($_POST ? $_POST["error_stops"] : isset($_GET["import"]) || $_GET["error_stops"]), lang(169)) . "\n";
echo checkbox("only_errors", 1, ($_POST ? $_POST["only_errors"] : isset($_GET["import"]) || $_GET["only_errors"]), lang(170)) . "\n";
echo input_token();

if (!isset($_GET["import"]) && $history) {
	print_fieldset("history", lang(171), $_GET["history"] != "");
	for ($val = end($history); $val; $val = prev($history)) { // not array_reverse() to save memory
		$key = key($history);
		list($q, $time, $elapsed) = $val;
		echo '<a href="' . h(ME . "sql=&history=$key") . '">' . lang(10) . "</a>"
			. " <span class='time' title='" . @date('Y-m-d', $time) . "'>" . @date("H:i:s", $time) . "</span>" // @ - time zone may be not set
			. " <code class='jush-" . JUSH . "'>" . shorten_utf8(ltrim(str_replace("\n", " ", str_replace("\r", "", preg_replace("~^(#|$line_comment).*~m", '', $q)))), 80, "</code>")
			. ($elapsed ? " <span class='time'>($elapsed)</span>" : "")
			. "<br>\n"
		;
	}
	echo "<input type='submit' name='clear' value='" . lang(172) . "'>\n";
	echo "<a href='" . h(ME . "sql=&history=all") . "'>" . lang(173) . "</a>\n";
	echo "</div></fieldset>\n";
}
?>
</form>
<?php
} elseif (isset($_GET["edit"])) {
	?>
<?php
$TABLE = $_GET["edit"];
$fields = fields($TABLE);
$where = (isset($_GET["select"])
	? ($_POST["check"] && count($_POST["check"]) == 1 ? where_check($_POST["check"][0], $fields) : "")
	: where($_GET, $fields)
);
$update = (isset($_GET["select"]) ? $_POST["edit"] : $where);
foreach ($fields as $name => $field) {
	if (!isset($field["privileges"][$update ? "update" : "insert"]) || adminer()->fieldName($field) == "" || $field["generated"]) {
		unset($fields[$name]);
	}
}

if ($_POST && !$error && !isset($_GET["select"])) {
	$location = $_POST["referer"];
	if ($_POST["insert"]) { // continue edit or insert
		$location = ($update ? null : $_SERVER["REQUEST_URI"]);
	} elseif (!preg_match('~^.+&select=.+$~', $location)) {
		$location = ME . "select=" . urlencode($TABLE);
	}

	$indexes = indexes($TABLE);
	$unique_array = unique_array($_GET["where"], $indexes);
	$query_where = "\nWHERE $where";

	if (isset($_POST["delete"])) {
		queries_redirect(
			$location,
			lang(174),
			driver()->delete($TABLE, $query_where, $unique_array ? 0 : 1)
		);

	} else {
		$set = array();
		foreach ($fields as $name => $field) {
			$val = process_input($field);
			if ($val !== false && $val !== null) {
				$set[idf_escape($name)] = $val;
			}
		}

		if ($update) {
			if (!$set) {
				redirect($location);
			}
			queries_redirect(
				$location,
				lang(175),
				driver()->update($TABLE, $set, $query_where, $unique_array ? 0 : 1)
			);
			if (is_ajax()) {
				page_headers();
				page_messages($error);
				exit;
			}
		} else {
			$result = driver()->insert($TABLE, $set);
			$last_id = ($result ? last_id($result) : 0);
			queries_redirect($location, lang(176, ($last_id ? " $last_id" : "")), $result); //! link
		}
	}
}

$row = null;
if ($_POST["save"]) {
	$row = (array) $_POST["fields"];
} elseif ($where) {
	$select = array();
	foreach ($fields as $name => $field) {
		if (isset($field["privileges"]["select"])) {
			$as = ($_POST["clone"] && $field["auto_increment"] ? "''" : convert_field($field));
			$select[] = ($as ? "$as AS " : "") . idf_escape($name);
		}
	}
	$row = array();
	if (!support("table")) {
		$select = array("*");
	}
	if ($select) {
		$result = driver()->select($TABLE, $select, array($where), $select, array(), (isset($_GET["select"]) ? 2 : 1));
		if (!$result) {
			$error = error();
		} else {
			$row = $result->fetch_assoc();
			if (!$row) { // MySQLi returns null
				$row = false;
			}
		}
		if (isset($_GET["select"]) && (!$row || $result->fetch_assoc())) { // $result->num_rows != 1 isn't available in all drivers
			$row = null;
		}
	}
}

if (!support("table") && !$fields) { // used by Mongo and SimpleDB
	if (!$where) { // insert
		$result = driver()->select($TABLE, array("*"), array(), array("*"));
		$row = ($result ? $result->fetch_assoc() : false);
		if (!$row) {
			$row = array(driver()->primary => "");
		}
	}
	if ($row) {
		foreach ($row as $key => $val) {
			if (!$where) {
				$row[$key] = null;
			}
			$fields[$key] = array("field" => $key, "null" => ($key != driver()->primary), "auto_increment" => ($key == driver()->primary));
		}
	}
}

edit_form($TABLE, $fields, $row, $update, $error);

} elseif (isset($_GET["create"])) {
	?>
<?php
$TABLE = $_GET["create"];
$partition_by = driver()->partitionBy;
$partitions_info = ($partition_by ? driver()->partitionsInfo($TABLE) : array());

$referencable_primary = referencable_primary($TABLE);
$foreign_keys = array();
foreach ($referencable_primary as $table_name => $field) {
	$foreign_keys[str_replace("`", "``", $table_name) . "`" . str_replace("`", "``", $field["field"])] = $table_name; // not idf_escape() - used in JS
}

$orig_fields = array();
$table_status = array();
if ($TABLE != "") {
	$orig_fields = fields($TABLE);
	$table_status = table_status1($TABLE);
	if (count($table_status) < 2) { // there's only the Name field
		$error = lang(9);
	}
}

$row = $_POST;
$row["fields"] = (array) $row["fields"];
if ($row["auto_increment_col"]) {
	$row["fields"][$row["auto_increment_col"]]["auto_increment"] = true;
}

if ($_POST) {
	save_settings(array("comments" => $_POST["comments"], "defaults" => $_POST["defaults"]));
}

if ($_POST && !process_fields($row["fields"]) && !$error) {
	if ($_POST["drop"]) {
		queries_redirect(substr(ME, 0, -1), lang(177), drop_tables(array($TABLE)));
	} else {
		$fields = array();
		$all_fields = array();
		$use_all_fields = false;
		$foreign = array();
		$orig_field = reset($orig_fields);
		$after = " FIRST";

		foreach ($row["fields"] as $key => $field) {
			$foreign_key = $foreign_keys[$field["type"]];
			$type_field = ($foreign_key !== null ? $referencable_primary[$foreign_key] : $field); //! can collide with user defined type
			if ($field["field"] != "") {
				if (!$field["generated"]) {
					$field["default"] = null;
				}
				$process_field = process_field($field, $type_field);
				$all_fields[] = array($field["orig"], $process_field, $after);
				if (!$orig_field || $process_field !== process_field($orig_field, $orig_field)) {
					$fields[] = array($field["orig"], $process_field, $after);
					if ($field["orig"] != "" || $after) {
						$use_all_fields = true;
					}
				}
				if ($foreign_key !== null) {
					$foreign[idf_escape($field["field"])] = ($TABLE != "" && JUSH != "sqlite" ? "ADD" : " ") . format_foreign_key(array(
						'table' => $foreign_keys[$field["type"]],
						'source' => array($field["field"]),
						'target' => array($type_field["field"]),
						'on_delete' => $field["on_delete"],
					));
				}
				$after = " AFTER " . idf_escape($field["field"]);
			} elseif ($field["orig"] != "") {
				$use_all_fields = true;
				$fields[] = array($field["orig"]);
			}
			if ($field["orig"] != "") {
				$orig_field = next($orig_fields);
				if (!$orig_field) {
					$after = "";
				}
			}
		}

		$partitioning = array();
		if (in_array($row["partition_by"], $partition_by)) {
			foreach ($row as $key => $val) {
				if (preg_match('~^partition~', $key)) {
					$partitioning[$key] = $val;
				}
			}
			foreach ($partitioning["partition_names"] as $key => $name) {
				if ($name == "") {
					unset($partitioning["partition_names"][$key]);
					unset($partitioning["partition_values"][$key]);
				}
			}
			$partitioning["partition_names"] = array_values($partitioning["partition_names"]);
			$partitioning["partition_values"] = array_values($partitioning["partition_values"]);
			if ($partitioning == $partitions_info) {
				$partitioning = array();
			}
		} elseif (preg_match("~partitioned~", $table_status["Create_options"])) {
			$partitioning = null;
		}

		$message = lang(178);
		if ($TABLE == "") {
			cookie("adminer_engine", $row["Engine"]);
			$message = lang(179);
		}
		$name = trim($row["name"]);

		queries_redirect(ME . (support("table") ? "table=" : "select=") . urlencode($name), $message, alter_table(
			$TABLE,
			$name,
			(JUSH == "sqlite" && ($use_all_fields || $foreign) ? $all_fields : $fields),
			$foreign,
			($row["Comment"] != $table_status["Comment"] ? $row["Comment"] : null),
			($row["Engine"] && $row["Engine"] != $table_status["Engine"] ? $row["Engine"] : ""),
			($row["Collation"] && $row["Collation"] != $table_status["Collation"] ? $row["Collation"] : ""),
			($row["Auto_increment"] != "" ? number($row["Auto_increment"]) : ""),
			$partitioning
		));
	}
}

page_header(($TABLE != "" ? lang(41) : lang(75)), $error, array("table" => $TABLE), h($TABLE));

if (!$_POST) {
	$types = driver()->types();
	$row = array(
		"Engine" => $_COOKIE["adminer_engine"],
		"fields" => array(array("field" => "", "type" => (isset($types["int"]) ? "int" : (isset($types["integer"]) ? "integer" : "")), "on_update" => "")),
		"partition_names" => array(""),
	);

	if ($TABLE != "") {
		$row = $table_status;
		$row["name"] = $TABLE;
		$row["fields"] = array();
		if (!$_GET["auto_increment"]) { // don't prefill by original Auto_increment for the sake of performance and not reusing deleted ids
			$row["Auto_increment"] = "";
		}
		foreach ($orig_fields as $field) {
			$field["generated"] = $field["generated"] ?: (isset($field["default"]) ? "DEFAULT" : "");
			$row["fields"][] = $field;
		}

		if ($partition_by) {
			$row += $partitions_info;
			$row["partition_names"][] = "";
			$row["partition_values"][] = "";
		}
	}
}

$collations = collations();
if (is_array(reset($collations))) {
	$collations = call_user_func_array('array_merge', array_values($collations));
}
$engines = driver()->engines();
// case of engine may differ
foreach ($engines as $engine) {
	if (!strcasecmp($engine, $row["Engine"])) {
		$row["Engine"] = $engine;
		break;
	}
}
?>

<form action="" method="post" id="form">
<p>
<?php
if (support("columns") || $TABLE == "") {
	echo lang(180) . ": <input name='name'" . ($TABLE == "" && !$_POST ? " autofocus" : "") . " data-maxlength='64' value='" . h($row["name"]) . "' autocapitalize='off'>\n";
	echo ($engines ? html_select("Engine", array("" => "(" . lang(181) . ")") + $engines, $row["Engine"]) . on_help("event.target.value", 1) . script("qsl('select').onchange = helpClose;") . "\n" : "");
	if ($collations) {
		echo "<datalist id='collations'>" . optionlist($collations) . "</datalist>\n";
		echo (preg_match("~sqlite|mssql~", JUSH) ? "" : "<input list='collations' name='Collation' value='" . h($row["Collation"]) . "' placeholder='(" . lang(104) . ")'>\n");
	}
	echo "<input type='submit' value='" . lang(14) . "'>\n";
}

if (support("columns")) {
	echo "<div class='scrollable'>\n";
	echo "<table id='edit-fields' class='nowrap'>\n";
	edit_fields($row["fields"], $collations, "TABLE", $foreign_keys);
	echo "</table>\n";
	echo script("editFields();");
	echo "</div>\n<p>\n";
	echo lang(49) . ": <input type='number' name='Auto_increment' class='size' value='" . h($row["Auto_increment"]) . "'>\n";
	echo checkbox("defaults", 1, ($_POST ? $_POST["defaults"] : get_setting("defaults")), lang(182), "columnShow(this.checked, 5)", "jsonly");
	$comments = ($_POST ? $_POST["comments"] : get_setting("comments"));
	echo (support("comment")
		? checkbox("comments", 1, $comments, lang(48), "editingCommentsClick(this, true);", "jsonly")
			. ' ' . (preg_match('~\n~', $row["Comment"])
				? "<textarea name='Comment' rows='2' cols='20'" . ($comments ? "" : " class='hidden'") . ">" . h($row["Comment"]) . "</textarea>"
				: '<input name="Comment" value="' . h($row["Comment"]) . '" data-maxlength="' . (min_version(5.5) ? 2048 : 60) . '"' . ($comments ? "" : " class='hidden'") . '>'
			)
		: '')
	;
	?>
<p>
<input type="submit" value="<?php echo lang(14); ?>">
<?php } ?>

<?php if ($TABLE != "") { ?>
<input type="submit" name="drop" value="<?php echo lang(130); ?>"><?php echo confirm(lang(183, $TABLE)); ?>
<?php } ?>
<?php
if ($partition_by && (JUSH == 'sql' || $TABLE == "")) {
	$partition_table = preg_match('~RANGE|LIST~', $row["partition_by"]);
	print_fieldset("partition", lang(184), $row["partition_by"]);
	echo "<p>" . html_select("partition_by", array_merge(array(""), $partition_by), $row["partition_by"]) . on_help("event.target.value.replace(/./, 'PARTITION BY \$&')", 1) . script("qsl('select').onchange = partitionByChange;");
	echo "(<input name='partition' value='" . h($row["partition"]) . "'>)\n";
	echo lang(185) . ": <input type='number' name='partitions' class='size" . ($partition_table || !$row["partition_by"] ? " hidden" : "") . "' value='" . h($row["partitions"]) . "'>\n";
	echo "<table id='partition-table'" . ($partition_table ? "" : " class='hidden'") . ">\n";
	echo "<thead><tr><th>" . lang(186) . "<th>" . lang(187) . "</thead>\n";
	foreach ($row["partition_names"] as $key => $val) {
		echo '<tr>';
		echo '<td><input name="partition_names[]" value="' . h($val) . '" autocapitalize="off">';
		echo ($key == count($row["partition_names"]) - 1 ? script("qsl('input').oninput = partitionNameChange;") : '');
		echo '<td><input name="partition_values[]" value="' . h(idx($row["partition_values"], $key)) . '">';
	}
	echo "</table>\n</div></fieldset>\n";
}
echo input_token();
?>
</form>
<?php
} elseif (isset($_GET["indexes"])) {
	?>
<?php
$TABLE = $_GET["indexes"];
$index_types = array("PRIMARY", "UNIQUE", "INDEX");
$table_status = table_status1($TABLE, true);
$index_algorithms = driver()->indexAlgorithms($table_status);
if (preg_match('~MyISAM|M?aria' . (min_version(5.6, '10.0.5') ? '|InnoDB' : '') . '~i', $table_status["Engine"])) {
	$index_types[] = "FULLTEXT";
}
if (preg_match('~MyISAM|M?aria' . (min_version(5.7, '10.2.2') ? '|InnoDB' : '') . '~i', $table_status["Engine"])) {
	$index_types[] = "SPATIAL";
}
$indexes = indexes($TABLE);
$fields = fields($TABLE);
$primary = array();
if (JUSH == "mongo") { // doesn't support primary key
	$primary = $indexes["_id_"];
	unset($index_types[0]);
	unset($indexes["_id_"]);
}
$row = $_POST;
if ($row) {
	save_settings(array("index_options" => $row["options"]));
}
if ($_POST && !$error && !$_POST["add"] && !$_POST["drop_col"]) {
	$alter = array();
	foreach ($row["indexes"] as $index) {
		$name = $index["name"];
		if (in_array($index["type"], $index_types)) {
			$columns = array();
			$lengths = array();
			$descs = array();
			$index_condition = (support("partial_indexes") ? $index["partial"] : "");
			$index_algorithm = (in_array($index["algorithm"], $index_algorithms) ? $index["algorithm"] : "");
			$set = array();
			ksort($index["columns"]);
			foreach ($index["columns"] as $key => $column) {
				if ($column != "") {
					$length = idx($index["lengths"], $key);
					$desc = idx($index["descs"], $key);
					$set[] = ($fields[$column] ? idf_escape($column) : $column) . ($length ? "(" . (+$length) . ")" : "") . ($desc ? " DESC" : "");
					$columns[] = $column;
					$lengths[] = ($length ?: null);
					$descs[] = $desc;
				}
			}

			$existing = $indexes[$name];
			if ($existing) {
				ksort($existing["columns"]);
				ksort($existing["lengths"]);
				ksort($existing["descs"]);
				if (
					$index["type"] == $existing["type"]
					&& array_values($existing["columns"]) === $columns
					&& (!$existing["lengths"] || array_values($existing["lengths"]) === $lengths)
					&& array_values($existing["descs"]) === $descs
					&& $existing["partial"] == $index_condition
					&& (!$index_algorithms || $existing["algorithm"] == $index_algorithm)
				) {
					// skip existing index
					unset($indexes[$name]);
					continue;
				}
			}
			if ($columns) {
				$alter[] = array($index["type"], $name, $set, $index_algorithm, $index_condition);
			}
		}
	}

	// drop removed indexes
	foreach ($indexes as $name => $existing) {
		$alter[] = array($existing["type"], $name, "DROP");
	}
	if (!$alter) {
		redirect(ME . "table=" . urlencode($TABLE));
	}
	queries_redirect(ME . "table=" . urlencode($TABLE), lang(188), alter_indexes($TABLE, $alter));
}

page_header(lang(138), $error, array("table" => $TABLE), h($TABLE));

$fields_keys = array_keys($fields);
if ($_POST["add"]) {
	foreach ($row["indexes"] as $key => $index) {
		if ($index["columns"][count($index["columns"])] != "") {
			$row["indexes"][$key]["columns"][] = "";
		}
	}
	$index = end($row["indexes"]);
	if ($index["type"] || array_filter($index["columns"], 'strlen')) {
		$row["indexes"][] = array("columns" => array(1 => ""));
	}
}
if (!$row) {
	foreach ($indexes as $key => $index) {
		$indexes[$key]["name"] = $key;
		$indexes[$key]["columns"][] = "";
	}
	$indexes[] = array("columns" => array(1 => ""));
	$row["indexes"] = $indexes;
}
$lengths = (JUSH == "sql" || JUSH == "mssql");
$show_options = ($_POST ? $_POST["options"] : get_setting("index_options"));
?>

<form action="" method="post">
<div class="scrollable">
<table class="nowrap">
<thead><tr>
<th id="label-type"><?php echo lang(189); ?>
<?php
$idxopts = " class='idxopts" . ($show_options ? "" : " hidden") . "'";
if ($index_algorithms) {
	echo "<th id='label-algorithm'$idxopts>" . lang(190) . doc_link(array(
		'sql' => 'create-index.html#create-index-storage-engine-index-types',
		'mariadb' => 'storage-engine-index-types/',
		'pgsql' => 'indexes-types.html',
	));
}
?>
<th><input type="submit" class="wayoff"><?php
echo lang(191) . ($lengths ? "<span$idxopts> (" . lang(192) . ")</span>" : "");
if ($lengths || support("descidx")) {
	echo checkbox("options", 1, $show_options, lang(110), "indexOptionsShow(this.checked)", "jsonly") . "\n";
}
?>
<th id="label-name"><?php echo lang(193); ?>
<?php
if (support("partial_indexes")) {
	echo "<th id='label-condition'$idxopts>" . lang(194);
}
?>
<th><noscript><?php echo icon("plus", "add[0]", "+", lang(111)); ?></noscript>
</thead>
<?php
if ($primary) {
	echo "<tr><td>PRIMARY<td>";
	foreach ($primary["columns"] as $key => $column) {
		echo select_input(" disabled", $fields_keys, $column);
		echo "<label><input disabled type='checkbox'>" . lang(57) . "</label> ";
	}
	echo "<td><td>\n";
}
$j = 1;
foreach ($row["indexes"] as $index) {
	if (!$_POST["drop_col"] || $j != key($_POST["drop_col"])) {
		echo "<tr><td>" . html_select("indexes[$j][type]", array(-1 => "") + $index_types, $index["type"], ($j == count($row["indexes"]) ? "indexesAddRow.call(this);" : ""), "label-type");

		if ($index_algorithms) {
			echo "<td$idxopts>" . html_select("indexes[$j][algorithm]", array_merge(array(""), $index_algorithms), $index['algorithm'], "label-algorithm");
		}

		echo "<td>";
		ksort($index["columns"]);
		$i = 1;
		foreach ($index["columns"] as $key => $column) {
			echo "<span>" . select_input(
				" name='indexes[$j][columns][$i]' title='" . lang(46) . "'",
				($fields && ($column == "" || $fields[$column]) ? array_combine($fields_keys, $fields_keys) : array()),
				$column,
				"partial(" . ($i == count($index["columns"]) ? "indexesAddColumn" : "indexesChangeColumn") . ", '" . js_escape(JUSH == "sql" ? "" : $_GET["indexes"] . "_") . "')"
			);
			echo "<span$idxopts>";
			echo ($lengths ? "<input type='number' name='indexes[$j][lengths][$i]' class='size' value='" . h(idx($index["lengths"], $key)) . "' title='" . lang(109) . "'>" : "");
			echo (support("descidx") ? checkbox("indexes[$j][descs][$i]", 1, idx($index["descs"], $key), lang(57)) : "");
			echo "</span> </span>";
			$i++;
		}

		echo "<td><input name='indexes[$j][name]' value='" . h($index["name"]) . "' autocapitalize='off' aria-labelledby='label-name'>\n";
		if (support("partial_indexes")) {
			echo "<td$idxopts><input name='indexes[$j][partial]' value='" . h($index["partial"]) . "' autocapitalize='off' aria-labelledby='label-condition'>\n";
		}
		echo "<td>" . icon("cross", "drop_col[$j]", "x", lang(114)) . script("qsl('button').onclick = partial(editingRemoveRow, 'indexes\$1[type]');");
	}
	$j++;
}
?>
</table>
</div>
<p>
<input type="submit" value="<?php echo lang(14); ?>">
<?php echo input_token(); ?>
</form>
<?php
} elseif (isset($_GET["database"])) {
	?>
<?php
$row = $_POST;

if ($_POST && !$error && !$_POST["add"]) {
	$name = trim($row["name"]);
	if ($_POST["drop"]) {
		$_GET["db"] = ""; // to save in global history
		queries_redirect(remove_from_uri("db|database"), lang(195), drop_databases(array(DB)));
	} elseif (DB !== $name) {
		// create or rename database
		if (DB != "") {
			$_GET["db"] = $name;
			queries_redirect(preg_replace('~\bdb=[^&]*&~', '', ME) . "db=" . urlencode($name), lang(196), rename_database($name, $row["collation"]));
		} else {
			$databases = explode("\n", str_replace("\r", "", $name));
			$success = true;
			$last = "";
			foreach ($databases as $db) {
				if (count($databases) == 1 || $db != "") { // ignore empty lines but always try to create single database
					if (!create_database($db, $row["collation"])) {
						$success = false;
					}
					$last = $db;
				}
			}
			restart_session();
			set_session("dbs", null);
			queries_redirect(ME . "db=" . urlencode($last), lang(197), $success);
		}
	} else {
		// alter database
		if (!$row["collation"]) {
			redirect(substr(ME, 0, -1));
		}
		query_redirect("ALTER DATABASE " . idf_escape($name) . (preg_match('~^[a-z0-9_]+$~i', $row["collation"]) ? " COLLATE $row[collation]" : ""), substr(ME, 0, -1), lang(198));
	}
}

page_header(DB != "" ? lang(65) : lang(118), $error, array(), h(DB));

$collations = collations();
$name = DB;
if ($_POST) {
	$name = $row["name"];
} elseif (DB != "") {
	$row["collation"] = db_collation(DB, $collations);
} elseif (JUSH == "sql") {
	// propose database name with limited privileges
	foreach (get_vals("SHOW GRANTS") as $grant) {
		if (preg_match('~ ON (`(([^\\\\`]|``|\\\\.)*)%`\.\*)?~', $grant, $match) && $match[1]) {
			$name = stripcslashes(idf_unescape("`$match[2]`"));
			break;
		}
	}
}
?>

<form action="" method="post">
<p>
<?php
echo ($_POST["add"] || strpos($name, "\n")
	? '<textarea autofocus name="name" rows="10" cols="40">' . h($name) . '</textarea><br>'
	: '<input name="name" autofocus value="' . h($name) . '" data-maxlength="64" autocapitalize="off">'
) . "\n" . ($collations ? html_select("collation", array("" => "(" . lang(104) . ")") + $collations, $row["collation"]) . doc_link(array(
	'sql' => "charset-charsets.html",
	'mariadb' => "supported-character-sets-and-collations/",
	'mssql' => "relational-databases/system-functions/sys-fn-helpcollations-transact-sql",
)) : "");
?>
<input type="submit" value="<?php echo lang(14); ?>">
<?php
if (DB != "") {
	echo "<input type='submit' name='drop' value='" . lang(130) . "'>" . confirm(lang(183, DB)) . "\n";
} elseif (!$_POST["add"] && $_GET["db"] == "") {
	echo icon("plus", "add[0]", "+", lang(111)) . "\n";
}
echo input_token();
?>
</form>
<?php
} elseif (isset($_GET["scheme"])) {
	?>
<?php
$row = $_POST;

if ($_POST && !$error) {
	$link = preg_replace('~ns=[^&]*&~', '', ME) . "ns=";
	if ($_POST["drop"]) {
		query_redirect("DROP SCHEMA " . idf_escape($_GET["ns"]), $link, lang(199));
	} else {
		$name = trim($row["name"]);
		$link .= urlencode($name);
		if ($_GET["ns"] == "") {
			query_redirect("CREATE SCHEMA " . idf_escape($name), $link, lang(200));
		} elseif ($_GET["ns"] != $name) {
			query_redirect("ALTER SCHEMA " . idf_escape($_GET["ns"]) . " RENAME TO " . idf_escape($name), $link, lang(201)); //! sp_rename in MS SQL
		} else {
			redirect($link);
		}
	}
}

page_header($_GET["ns"] != "" ? lang(66) : lang(67), $error);

if (!$row) {
	$row["name"] = $_GET["ns"];
}
?>

<form action="" method="post">
<p><input name="name" autofocus value="<?php echo h($row["name"]); ?>" autocapitalize="off">
<input type="submit" value="<?php echo lang(14); ?>">
<?php
if ($_GET["ns"] != "") {
	echo "<input type='submit' name='drop' value='" . lang(130) . "'>" . confirm(lang(183, $_GET["ns"])) . "\n";
}
echo input_token();
?>
</form>
<?php
} elseif (isset($_GET["call"])) {
	?>
<?php
$PROCEDURE = ($_GET["name"] ?: $_GET["call"]);
page_header(lang(202) . ": " . h($PROCEDURE), $error);

$routine = routine($_GET["call"], (isset($_GET["callf"]) ? "FUNCTION" : "PROCEDURE"));
$in = array();
$out = array();
foreach ($routine["fields"] as $i => $field) {
	if (substr($field["inout"], -3) == "OUT" && JUSH == 'sql') {
		$out[$i] = "@" . idf_escape($field["field"]) . " AS " . idf_escape($field["field"]);
	}
	if (!$field["inout"] || substr($field["inout"], 0, 2) == "IN") {
		$in[] = $i;
	}
}

if (!$error && $_POST) {
	$call = array();
	foreach ($routine["fields"] as $key => $field) {
		$val = "";
		if (in_array($key, $in)) {
			$val = process_input($field);
			if ($val === false) {
				$val = "''";
			}
			if (isset($out[$key])) {
				connection()->query("SET @" . idf_escape($field["field"]) . " = $val");
			}
		}
		if (isset($out[$key])) {
			$call[] = "@" . idf_escape($field["field"]);
		} elseif (in_array($key, $in)) {
			$call[] = $val;
		}
	}

	$query = (isset($_GET["callf"]) ? "SELECT " : "CALL ") . ($routine["returns"]["type"] == "record" ? "* FROM " : "") . table($PROCEDURE) . "(" . implode(", ", $call) . ")";
	$start = microtime(true);
	$result = connection()->multi_query($query);
	$affected = connection()->affected_rows; // getting warnings overwrites this
	echo adminer()->selectQuery($query, $start, !$result);

	if (!$result) {
		echo "<p class='error'>" . error() . "\n";
	} else {
		$connection2 = connect();
		if ($connection2) {
			$connection2->select_db(DB);
		}

		do {
			$result = connection()->store_result();
			if (is_object($result)) {
				print_select_result($result, $connection2);
			} else {
				echo "<p class='message'>" . lang(203, $affected)
					. " <span class='time'>" . @date("H:i:s") . "</span>\n" // @ - time zone may be not set
				;
			}
		} while (connection()->next_result());

		if ($out) {
			print_select_result(connection()->query("SELECT " . implode(", ", $out)));
		}
	}
}
?>

<form action="" method="post">
<?php
if ($in) {
	echo "<table class='layout'>\n";
	foreach ($in as $key) {
		$field = $routine["fields"][$key];
		$name = $field["field"];
		echo "<tr><th>" . adminer()->fieldName($field);
		$value = idx($_POST["fields"], $name);
		if ($value != "") {
			if ($field["type"] == "set") {
				$value = implode(",", $value);
			}
		}
		input($field, $value, idx($_POST["function"], $name, "")); // param name can be empty
		echo "\n";
	}
	echo "</table>\n";
}
?>
<p>
<input type="submit" value="<?php echo lang(202); ?>">
<?php echo input_token(); ?>
</form>

<pre>
<?php
/** Format string as table row
* @return string HTML
*/
function pre_tr(string $s): string {
	return preg_replace('~^~m', '<tr>', preg_replace('~\|~', '<td>', preg_replace('~\|$~m', "", rtrim($s))));
}

$table = '(\+--[-+]+\+\n)';
$row = '(\| .* \|\n)';
echo preg_replace_callback(
	"~^$table?$row$table?($row*)$table?~m",
	function ($match) {
		$first_row = pre_tr($match[2]);
		return "<table>\n" . ($match[1] ? "<thead>$first_row</thead>\n" : $first_row) . pre_tr($match[4]) . "\n</table>";
	},
	preg_replace(
		'~(\n(    -|mysql)&gt; )(.+)~',
		"\\1<code class='jush-sql'>\\3</code>",
		preg_replace('~(.+)\n---+\n~', "<b>\\1</b>\n", h($routine['comment']))
	)
);
?>
</pre>
<?php
} elseif (isset($_GET["foreign"])) {
	?>
<?php
$TABLE = $_GET["foreign"];
$name = $_GET["name"];
$row = $_POST;

if ($_POST && !$error && !$_POST["add"] && !$_POST["change"] && !$_POST["change-js"]) {
	if (!$_POST["drop"]) {
		$row["source"] = array_filter($row["source"], 'strlen');
		ksort($row["source"]); // enforce input order
		$target = array();
		foreach ($row["source"] as $key => $val) {
			$target[$key] = $row["target"][$key];
		}
		$row["target"] = $target;
	}

	if (JUSH == "sqlite") {
		$result = recreate_table($TABLE, $TABLE, array(), array(), array(" $name" => ($row["drop"] ? "" : " " . format_foreign_key($row))));
	} else {
		$alter = "ALTER TABLE " . table($TABLE);
		$result = ($name == "" || queries("$alter DROP " . (JUSH == "sql" ? "FOREIGN KEY " : "CONSTRAINT ") . idf_escape($name)));
		if (!$row["drop"]) {
			$result = queries("$alter ADD" . format_foreign_key($row));
		}
	}
	queries_redirect(
		ME . "table=" . urlencode($TABLE),
		($row["drop"] ? lang(204) : ($name != "" ? lang(205) : lang(206))),
		$result
	);
	if (!$row["drop"]) {
		$error = lang(207); //! no partitioning
	}
}

page_header(lang(208), $error, array("table" => $TABLE), h($TABLE));

if ($_POST) {
	ksort($row["source"]);
	if ($_POST["add"]) {
		$row["source"][] = "";
	} elseif ($_POST["change"] || $_POST["change-js"]) {
		$row["target"] = array();
	}
} elseif ($name != "") {
	$foreign_keys = foreign_keys($TABLE);
	$row = $foreign_keys[$name];
	$row["source"][] = "";
} else {
	$row["table"] = $TABLE;
	$row["source"] = array("");
}
?>

<form action="" method="post">
<?php
$source = array_keys(fields($TABLE)); //! no text and blob
if ($row["db"] != "") {
	connection()->select_db($row["db"]);
}
if ($row["ns"] != "") {
	$orig_schema = get_schema();
	set_schema($row["ns"]);
}
$referencable = array_keys(array_filter(table_status('', true), 'Adminer\fk_support'));
$target = array_keys(fields(in_array($row["table"], $referencable) ? $row["table"] : reset($referencable)));
$onchange = "this.form['change-js'].value = '1'; this.form.submit();";
echo "<p><label>" . lang(209) . ": " . html_select("table", $referencable, $row["table"], $onchange) . "</label>\n";
if (support("scheme")) {
	$schemas = array_filter(adminer()->schemas(), function ($schema) {
		return !preg_match('~^information_schema$~i', $schema);
	});
	echo "<label>" . lang(77) . ": " . html_select("ns", $schemas, $row["ns"] != "" ? $row["ns"] : $_GET["ns"], $onchange) . "</label>";
	if ($row["ns"] != "") {
		set_schema($orig_schema);
	}
} elseif (JUSH != "sqlite") {
	$dbs = array();
	foreach (adminer()->databases() as $db) {
		if (!information_schema($db)) {
			$dbs[] = $db;
		}
	}
	echo "<label>" . lang(76) . ": " . html_select("db", $dbs, $row["db"] != "" ? $row["db"] : $_GET["db"], $onchange) . "</label>";
}
echo input_hidden("change-js");
?>
<noscript><p><input type="submit" name="change" value="<?php echo lang(210); ?>"></noscript>
<table>
<thead><tr><th id="label-source"><?php echo lang(140); ?><th id="label-target"><?php echo lang(141); ?></thead>
<?php
$j = 0;
foreach ($row["source"] as $key => $val) {
	echo "<tr>";
	echo "<td>" . html_select("source[" . (+$key) . "]", array(-1 => "") + $source, $val, ($j == count($row["source"]) - 1 ? "foreignAddRow.call(this);" : ""), "label-source");
	echo "<td>" . html_select("target[" . (+$key) . "]", $target, idx($row["target"], $key), "", "label-target");
	$j++;
}
?>
</table>
<p>
<label><?php echo lang(106); ?>: <?php echo html_select("on_delete", array(-1 => "") + explode("|", driver()->onActions), $row["on_delete"]); ?></label>
<label><?php echo lang(105); ?>: <?php echo html_select("on_update", array(-1 => "") + explode("|", driver()->onActions), $row["on_update"]); ?></label>
<?php echo doc_link(array(
	'sql' => "innodb-foreign-key-constraints.html",
	'mariadb' => "foreign-keys/",
	'pgsql' => "sql-createtable.html#SQL-CREATETABLE-REFERENCES",
	'mssql' => "t-sql/statements/create-table-transact-sql",
	'oracle' => "SQLRF01111",
)); ?>
<p>
<input type="submit" value="<?php echo lang(14); ?>">
<noscript><p><input type="submit" name="add" value="<?php echo lang(211); ?>"></noscript>
<?php if ($name != "") { ?>
<input type="submit" name="drop" value="<?php echo lang(130); ?>"><?php echo confirm(lang(183, $name)); ?>
<?php } ?>
<?php echo input_token(); ?>
</form>
<?php
} elseif (isset($_GET["view"])) {
	?>
<?php
$TABLE = $_GET["view"];
$row = $_POST;
$orig_type = "VIEW";
if (JUSH == "pgsql" && $TABLE != "") {
	$status = table_status1($TABLE);
	$orig_type = strtoupper($status["Engine"]);
}

if ($_POST && !$error) {
	$name = trim($row["name"]);
	$as = " AS\n$row[select]";
	$location = ME . "table=" . urlencode($name);
	$message = lang(212);

	$type = ($_POST["materialized"] ? "MATERIALIZED VIEW" : "VIEW");

	if (!$_POST["drop"] && $TABLE == $name && JUSH != "sqlite" && $type == "VIEW" && $orig_type == "VIEW") {
		query_redirect((JUSH == "mssql" ? "ALTER" : "CREATE OR REPLACE") . " VIEW " . table($name) . $as, $location, $message);
	} else {
		$temp_name = $name . "_adminer_" . uniqid();
		drop_create(
			"DROP $orig_type " . table($TABLE),
			"CREATE $type " . table($name) . $as,
			"DROP $type " . table($name),
			"CREATE $type " . table($temp_name) . $as,
			"DROP $type " . table($temp_name),
			($_POST["drop"] ? substr(ME, 0, -1) : $location),
			lang(213),
			$message,
			lang(214),
			$TABLE,
			$name
		);
	}
}

if (!$_POST && $TABLE != "") {
	$row = view($TABLE);
	$row["name"] = $TABLE;
	$row["materialized"] = ($orig_type != "VIEW");
	if (!$error) {
		$error = error();
	}
}

page_header(($TABLE != "" ? lang(42) : lang(215)), $error, array("table" => $TABLE), h($TABLE));
?>

<form action="" method="post">
<p><?php echo lang(193); ?>: <input name="name" value="<?php echo h($row["name"]); ?>" data-maxlength="64" autocapitalize="off">
<?php echo (support("materializedview") ? " " . checkbox("materialized", 1, $row["materialized"], lang(134)) : ""); ?>
<p><?php textarea("select", $row["select"]); ?>
<p>
<input type="submit" value="<?php echo lang(14); ?>">
<?php if ($TABLE != "") { ?>
<input type="submit" name="drop" value="<?php echo lang(130); ?>"><?php echo confirm(lang(183, $TABLE)); ?>
<?php } ?>
<?php echo input_token(); ?>
</form>
<?php
} elseif (isset($_GET["event"])) {
	?>
<?php
$EVENT = $_GET["event"];
$intervals = array("YEAR", "QUARTER", "MONTH", "DAY", "HOUR", "MINUTE", "WEEK", "SECOND", "YEAR_MONTH", "DAY_HOUR", "DAY_MINUTE", "DAY_SECOND", "HOUR_MINUTE", "HOUR_SECOND", "MINUTE_SECOND");
$statuses = array("ENABLED" => "ENABLE", "DISABLED" => "DISABLE", "SLAVESIDE_DISABLED" => "DISABLE ON SLAVE");
$row = $_POST;

if ($_POST && !$error) {
	if ($_POST["drop"]) {
		query_redirect("DROP EVENT " . idf_escape($EVENT), substr(ME, 0, -1), lang(216));
	} elseif (in_array($row["INTERVAL_FIELD"], $intervals) && isset($statuses[$row["STATUS"]])) {
		$schedule = "\nON SCHEDULE " . ($row["INTERVAL_VALUE"]
			? "EVERY " . q($row["INTERVAL_VALUE"]) . " $row[INTERVAL_FIELD]"
			. ($row["STARTS"] ? " STARTS " . q($row["STARTS"]) : "")
			. ($row["ENDS"] ? " ENDS " . q($row["ENDS"]) : "") //! ALTER EVENT doesn't drop ENDS - MySQL bug #39173
			: "AT " . q($row["STARTS"])
			) . " ON COMPLETION" . ($row["ON_COMPLETION"] ? "" : " NOT") . " PRESERVE"
		;

		queries_redirect(
			substr(ME, 0, -1),
			($EVENT != "" ? lang(217) : lang(218)),
			queries(
				($EVENT != ""
				? "ALTER EVENT " . idf_escape($EVENT) . $schedule . ($EVENT != $row["EVENT_NAME"] ? "\nRENAME TO " . idf_escape($row["EVENT_NAME"]) : "")
				: "CREATE EVENT " . idf_escape($row["EVENT_NAME"]) . $schedule
				) . "\n" . $statuses[$row["STATUS"]] . " COMMENT " . q($row["EVENT_COMMENT"])
				. rtrim(" DO\n$row[EVENT_DEFINITION]", ";") . ";"
			)
		);
	}
}

page_header(($EVENT != "" ? lang(219) . ": " . h($EVENT) : lang(220)), $error);

if (!$row && $EVENT != "") {
	$rows = get_rows("SELECT * FROM information_schema.EVENTS WHERE EVENT_SCHEMA = " . q(DB) . " AND EVENT_NAME = " . q($EVENT));
	$row = reset($rows);
}
?>

<form action="" method="post">
<table class="layout">
<tr><th><?php echo lang(193); ?><td><input name="EVENT_NAME" value="<?php echo h($row["EVENT_NAME"]); ?>" data-maxlength="64" autocapitalize="off">
<tr><th title="datetime"><?php echo lang(221); ?><td><input name="STARTS" value="<?php echo h("$row[EXECUTE_AT]$row[STARTS]"); ?>">
<tr><th title="datetime"><?php echo lang(222); ?><td><input name="ENDS" value="<?php echo h($row["ENDS"]); ?>">
<tr><th><?php echo lang(223); ?><td><input type="number" name="INTERVAL_VALUE" value="<?php echo h($row["INTERVAL_VALUE"]); ?>" class="size"> <?php echo html_select("INTERVAL_FIELD", $intervals, $row["INTERVAL_FIELD"]); ?>
<tr><th><?php echo lang(121); ?><td><?php echo html_select("STATUS", $statuses, $row["STATUS"]); ?>
<tr><th><?php echo lang(48); ?><td><input name="EVENT_COMMENT" value="<?php echo h($row["EVENT_COMMENT"]); ?>" data-maxlength="64">
<tr><th><td><?php echo checkbox("ON_COMPLETION", "PRESERVE", $row["ON_COMPLETION"] == "PRESERVE", lang(224)); ?>
</table>
<p><?php textarea("EVENT_DEFINITION", $row["EVENT_DEFINITION"]); ?>
<p>
<input type="submit" value="<?php echo lang(14); ?>">
<?php if ($EVENT != "") { ?>
<input type="submit" name="drop" value="<?php echo lang(130); ?>"><?php echo confirm(lang(183, $EVENT)); ?>
<?php } ?>
<?php echo input_token(); ?>
</form>
<?php
} elseif (isset($_GET["procedure"])) {
	?>
<?php
$PROCEDURE = ($_GET["name"] ?: $_GET["procedure"]);
$routine = (isset($_GET["function"]) ? "FUNCTION" : "PROCEDURE");
$row = $_POST;
$row["fields"] = (array) $row["fields"];

if ($_POST && !process_fields($row["fields"]) && !$error) {
	$orig = routine($_GET["procedure"], $routine);
	$temp_name = "$row[name]_adminer_" . uniqid();
	foreach ($row["fields"] as $key => $field) {
		if ($field["field"] == "") {
			unset($row["fields"][$key]);
		}
	}
	drop_create(
		"DROP $routine " . routine_id($PROCEDURE, $orig),
		create_routine($routine, $row),
		"DROP $routine " . routine_id($row["name"], $row),
		create_routine($routine, array("name" => $temp_name) + $row),
		"DROP $routine " . routine_id($temp_name, $row),
		substr(ME, 0, -1),
		lang(225),
		lang(226),
		lang(227),
		$PROCEDURE,
		$row["name"]
	);
}

page_header(($PROCEDURE != "" ? (isset($_GET["function"]) ? lang(228) : lang(229)) . ": " . h($PROCEDURE) : (isset($_GET["function"]) ? lang(230) : lang(231))), $error);

if (!$_POST) {
	if ($PROCEDURE == "") {
		$row["language"] = "sql";
	} else {
		$row = routine($_GET["procedure"], $routine);
		$row["name"] = $PROCEDURE;
	}
}

$collations = get_vals("SHOW CHARACTER SET");
sort($collations);
$routine_languages = routine_languages();
echo ($collations ? "<datalist id='collations'>" . optionlist($collations) . "</datalist>" : "");
?>

<form action="" method="post" id="form">
<p><?php echo lang(193); ?>: <input name="name" value="<?php echo h($row["name"]); ?>" data-maxlength="64" autocapitalize="off">
<?php echo ($routine_languages ? "<label>" . lang(19) . ": " . html_select("language", $routine_languages, $row["language"]) . "</label>\n" : ""); ?>
<input type="submit" value="<?php echo lang(14); ?>">
<div class="scrollable">
<table class="nowrap">
<?php
edit_fields($row["fields"], $collations, $routine);
if (isset($_GET["function"])) {
	echo "<tr><td>" . lang(232);
	edit_type("returns", (array) $row["returns"], $collations, array(), (JUSH == "pgsql" ? array("void", "trigger") : array()));
}
?>
</table>
<?php echo script("editFields();"); ?>
</div>
<p><?php textarea("definition", $row["definition"], 20); ?>
<p>
<input type="submit" value="<?php echo lang(14); ?>">
<?php if ($PROCEDURE != "") { ?>
<input type="submit" name="drop" value="<?php echo lang(130); ?>"><?php echo confirm(lang(183, $PROCEDURE)); ?>
<?php } ?>
<?php echo input_token(); ?>
</form>
<?php
} elseif (isset($_GET["sequence"])) {
	?>
<?php
$SEQUENCE = $_GET["sequence"];
$row = $_POST;

if ($_POST && !$error) {
	$link = substr(ME, 0, -1);
	$name = trim($row["name"]);
	if ($_POST["drop"]) {
		query_redirect("DROP SEQUENCE " . idf_escape($SEQUENCE), $link, lang(233));
	} elseif ($SEQUENCE == "") {
		query_redirect("CREATE SEQUENCE " . idf_escape($name), $link, lang(234));
	} elseif ($SEQUENCE != $name) {
		query_redirect("ALTER SEQUENCE " . idf_escape($SEQUENCE) . " RENAME TO " . idf_escape($name), $link, lang(235));
	} else {
		redirect($link);
	}
}

page_header($SEQUENCE != "" ? lang(236) . ": " . h($SEQUENCE) : lang(237), $error);

if (!$row) {
	$row["name"] = $SEQUENCE;
}
?>

<form action="" method="post">
<p><input name="name" value="<?php echo h($row["name"]); ?>" autocapitalize="off">
<input type="submit" value="<?php echo lang(14); ?>">
<?php
if ($SEQUENCE != "") {
	echo "<input type='submit' name='drop' value='" . lang(130) . "'>" . confirm(lang(183, $SEQUENCE)) . "\n";
}
echo input_token();
?>
</form>
<?php
} elseif (isset($_GET["type"])) {
	?>
<?php
$TYPE = $_GET["type"];
$row = $_POST;

if ($_POST && !$error) {
	$link = substr(ME, 0, -1);
	if ($_POST["drop"]) {
		query_redirect("DROP TYPE " . idf_escape($TYPE), $link, lang(238));
	} else {
		query_redirect("CREATE TYPE " . idf_escape(trim($row["name"])) . " $row[as]", $link, lang(239));
	}
}

page_header($TYPE != "" ? lang(240) . ": " . h($TYPE) : lang(241), $error);

if (!$row) {
	$row["as"] = "AS ";
}
?>

<form action="" method="post">
<p>
<?php
if ($TYPE != "") {
	$types = driver()->types();
	$enums = type_values($types[$TYPE]);
	if ($enums) {
		echo "<code class='jush-" . JUSH . "'>ENUM (" . h($enums) . ")</code>\n<p>";
	}
	echo "<input type='submit' name='drop' value='" . lang(130) . "'>" . confirm(lang(183, $TYPE)) . "\n";
} else {
	echo lang(193) . ": <input name='name' value='" . h($row['name']) . "' autocapitalize='off'>\n";
	echo doc_link(array(
		'pgsql' => "datatype-enum.html",
	), "?");
	textarea("as", $row["as"]);
	echo "<p><input type='submit' value='" . lang(14) . "'>\n";
}
echo input_token();
?>
</form>
<?php
} elseif (isset($_GET["check"])) {
	?>
<?php
$TABLE = $_GET["check"];
$name = $_GET["name"];
$row = $_POST;

if ($row && !$error) {
	if (JUSH == "sqlite") {
		$result = recreate_table($TABLE, $TABLE, array(), array(), array(), "", array(), "$name", ($row["drop"] ? "" : $row["clause"]));
	} else {
		$result = ($name == "" || queries("ALTER TABLE " . table($TABLE) . " DROP CONSTRAINT " . idf_escape($name)));
		if (!$row["drop"]) {
			$result = queries("ALTER TABLE " . table($TABLE) . " ADD" . ($row["name"] != "" ? " CONSTRAINT " . idf_escape($row["name"]) : "") . " CHECK ($row[clause])"); //! SQL injection
		}
	}
	queries_redirect(
		ME . "table=" . urlencode($TABLE),
		($row["drop"] ? lang(242) : ($name != "" ? lang(243) : lang(244))),
		$result
	);
}

page_header(($name != "" ? lang(245) . ": " . h($name) : lang(145)), $error, array("table" => $TABLE));

if (!$row) {
	$checks = driver()->checkConstraints($TABLE);
	$row = array("name" => $name, "clause" => $checks[$name]);
}
?>

<form action="" method="post">
<p><?php
if (JUSH != "sqlite") {
	echo lang(193) . ': <input name="name" value="' . h($row["name"]) . '" data-maxlength="64" autocapitalize="off"> ';
}
echo doc_link(array(
	'sql' => "create-table-check-constraints.html",
	'mariadb' => "constraint/",
	'pgsql' => "ddl-constraints.html#DDL-CONSTRAINTS-CHECK-CONSTRAINTS",
	'mssql' => "relational-databases/tables/create-check-constraints",
	'sqlite' => "lang_createtable.html#check_constraints",
), "?");
?>
<p><?php textarea("clause", $row["clause"]); ?>
<p><input type="submit" value="<?php echo lang(14); ?>">
<?php if ($name != "") { ?>
<input type="submit" name="drop" value="<?php echo lang(130); ?>"><?php echo confirm(lang(183, $name)); ?>
<?php } ?>
<?php echo input_token(); ?>
</form>
<?php
} elseif (isset($_GET["trigger"])) {
	?>
<?php
$TABLE = $_GET["trigger"];
$name = "$_GET[name]";
$trigger_options = trigger_options();
$row = (array) trigger($name, $TABLE) + array("Trigger" => $TABLE . "_bi");

if ($_POST) {
	if (!$error && in_array($_POST["Timing"], $trigger_options["Timing"]) && in_array($_POST["Event"], $trigger_options["Event"]) && in_array($_POST["Type"], $trigger_options["Type"])) {
		// don't use drop_create() because there may not be more triggers for the same action
		$on = " ON " . table($TABLE);
		$drop = "DROP TRIGGER " . idf_escape($name) . (JUSH == "pgsql" ? $on : "");
		$location = ME . "table=" . urlencode($TABLE);
		if ($_POST["drop"]) {
			query_redirect($drop, $location, lang(246));
		} else {
			if ($name != "") {
				queries($drop);
			}
			queries_redirect(
				$location,
				($name != "" ? lang(247) : lang(248)),
				queries(create_trigger($on, $_POST))
			);
			if ($name != "") {
				queries(create_trigger($on, $row + array("Type" => reset($trigger_options["Type"]))));
			}
		}
	}
	$row = $_POST;
}

page_header(($name != "" ? lang(249) . ": " . h($name) : lang(250)), $error, array("table" => $TABLE));
?>

<form action="" method="post" id="form">
<table class="layout">
<tr><th><?php echo lang(251); ?><td><?php echo html_select("Timing", $trigger_options["Timing"], $row["Timing"], "triggerChange(/^" . preg_quote($TABLE, "/") . "_[ba][iud]$/, '" . js_escape($TABLE) . "', this.form);"); ?>
<tr><th><?php echo lang(252); ?><td><?php echo html_select("Event", $trigger_options["Event"], $row["Event"], "this.form['Timing'].onchange();"); ?>
<?php echo (in_array("UPDATE OF", $trigger_options["Event"]) ? " <input name='Of' value='" . h($row["Of"]) . "' class='hidden'>": ""); ?>
<tr><th><?php echo lang(47); ?><td><?php echo html_select("Type", $trigger_options["Type"], $row["Type"]); ?>
</table>
<p><?php echo lang(193); ?>: <input name="Trigger" value="<?php echo h($row["Trigger"]); ?>" data-maxlength="64" autocapitalize="off">
<?php echo script("qs('#form')['Timing'].onchange();"); ?>
<p><?php textarea("Statement", $row["Statement"]); ?>
<p>
<input type="submit" value="<?php echo lang(14); ?>">
<?php if ($name != "") { ?>
<input type="submit" name="drop" value="<?php echo lang(130); ?>"><?php echo confirm(lang(183, $name)); ?>
<?php } ?>
<?php echo input_token(); ?>
</form>
<?php
} elseif (isset($_GET["user"])) {
	?>
<?php
$USER = $_GET["user"];
$privileges = array("" => array("All privileges" => ""));
foreach (get_rows("SHOW PRIVILEGES") as $row) {
	foreach (explode(",", ($row["Privilege"] == "Grant option" ? "" : $row["Context"])) as $context) {
		$privileges[$context][$row["Privilege"]] = $row["Comment"];
	}
}
$privileges["Server Admin"] += $privileges["File access on server"];
$privileges["Databases"]["Create routine"] = $privileges["Procedures"]["Create routine"]; // MySQL bug #30305
unset($privileges["Procedures"]["Create routine"]);
$privileges["Columns"] = array();
foreach (array("Select", "Insert", "Update", "References") as $val) {
	$privileges["Columns"][$val] = $privileges["Tables"][$val];
}
unset($privileges["Server Admin"]["Usage"]);
foreach ($privileges["Tables"] as $key => $val) {
	unset($privileges["Databases"][$key]);
}

$new_grants = array();
if ($_POST) {
	foreach ($_POST["objects"] as $key => $val) {
		$new_grants[$val] = (array) $new_grants[$val] + idx($_POST["grants"], $key, array());
	}
}
$grants = array();
$old_pass = "";

if (isset($_GET["host"]) && ($result = connection()->query("SHOW GRANTS FOR " . q($USER) . "@" . q($_GET["host"])))) { //! use information_schema for MySQL 5 - column names in column privileges are not escaped
	while ($row = $result->fetch_row()) {
		if (preg_match('~GRANT (.*) ON (.*) TO ~', $row[0], $match) && preg_match_all('~ *([^(,]*[^ ,(])( *\([^)]+\))?~', $match[1], $matches, PREG_SET_ORDER)) { //! escape the part between ON and TO
			foreach ($matches as $val) {
				if ($val[1] != "USAGE") {
					$grants["$match[2]$val[2]"][$val[1]] = true;
				}
				if (preg_match('~ WITH GRANT OPTION~', $row[0])) { //! don't check inside strings and identifiers
					$grants["$match[2]$val[2]"]["GRANT OPTION"] = true;
				}
			}
		}
		if (preg_match("~ IDENTIFIED BY PASSWORD '([^']+)~", $row[0], $match)) {
			$old_pass = $match[1];
		}
	}
}

if ($_POST && !$error) {
	$old_user = (isset($_GET["host"]) ? q($USER) . "@" . q($_GET["host"]) : "''");
	if ($_POST["drop"]) {
		query_redirect("DROP USER $old_user", ME . "privileges=", lang(253));
	} else {
		$new_user = q($_POST["user"]) . "@" . q($_POST["host"]); // if $_GET["host"] is not set then $new_user is always different
		$pass = $_POST["pass"];
		if ($pass != '' && !$_POST["hashed"] && !min_version(8)) {
			// compute hash in a separate query so that plain text password is not saved to history
			$pass = get_val("SELECT PASSWORD(" . q($pass) . ")");
			$error = !$pass;
		}

		$created = false;
		if (!$error) {
			if ($old_user != $new_user) {
				$created = queries((min_version(5) ? "CREATE USER" : "GRANT USAGE ON *.* TO") . " $new_user IDENTIFIED BY " . (min_version(8) ? "" : "PASSWORD ") . q($pass));
				$error = !$created;
			} elseif ($pass != $old_pass) {
				queries("SET PASSWORD FOR $new_user = " . q($pass));
			}
		}

		if (!$error) {
			$revoke = array();
			foreach ($new_grants as $object => $grant) {
				if (isset($_GET["grant"])) {
					$grant = array_filter($grant);
				}
				$grant = array_keys($grant);
				if (isset($_GET["grant"])) {
					// no rights to mysql.user table
					$revoke = array_diff(array_keys(array_filter($new_grants[$object], 'strlen')), $grant);
				} elseif ($old_user == $new_user) {
					$old_grant = array_keys((array) $grants[$object]);
					$revoke = array_diff($old_grant, $grant);
					$grant = array_diff($grant, $old_grant);
					unset($grants[$object]);
				}
				if (
					preg_match('~^(.+)\s*(\(.*\))?$~U', $object, $match) && (
					!grant("REVOKE", $revoke, $match[2], " ON $match[1] FROM $new_user") //! SQL injection
					|| !grant("GRANT", $grant, $match[2], " ON $match[1] TO $new_user"))
				) {
					$error = true;
					break;
				}
			}
		}

		if (!$error && isset($_GET["host"])) {
			if ($old_user != $new_user) {
				queries("DROP USER $old_user");
			} elseif (!isset($_GET["grant"])) {
				foreach ($grants as $object => $revoke) {
					if (preg_match('~^(.+)(\(.*\))?$~U', $object, $match)) {
						grant("REVOKE", array_keys($revoke), $match[2], " ON $match[1] FROM $new_user");
					}
				}
			}
		}

		queries_redirect(ME . "privileges=", (isset($_GET["host"]) ? lang(254) : lang(255)), !$error);

		if ($created) {
			// delete new user in case of an error
			connection()->query("DROP USER $new_user");
		}
	}
}

page_header((isset($_GET["host"]) ? lang(33) . ": " . h("$USER@$_GET[host]") : lang(153)), $error, array("privileges" => array('', lang(69))));

$row = $_POST;
if ($row) {
	$grants = $new_grants;
} else {
	$row = $_GET + array("host" => get_val("SELECT SUBSTRING_INDEX(CURRENT_USER, '@', -1)")); // create user on the same domain by default
	$row["pass"] = $old_pass;
	if ($old_pass != "") {
		$row["hashed"] = true;
	}
	$grants[(DB == "" || $grants ? "" : idf_escape(addcslashes(DB, "%_\\"))) . ".*"] = array();
}

?>
<form action="" method="post">
<table class="layout">
<tr><th><?php echo lang(32); ?><td><input name="host" data-maxlength="60" value="<?php echo h($row["host"]); ?>" autocapitalize="off">
<tr><th><?php echo lang(33); ?><td><input name="user" data-maxlength="80" value="<?php echo h($row["user"]); ?>" autocapitalize="off">
<tr><th><?php echo lang(34); ?><td><input name="pass" id="pass" value="<?php echo h($row["pass"]); ?>" autocomplete="new-password">
<?php echo ($row["hashed"] ? "" : script("typePassword(qs('#pass'));")); ?>
<?php echo (min_version(8) ? "" : checkbox("hashed", 1, $row["hashed"], lang(256), "typePassword(this.form['pass'], this.checked);")); ?>
</table>

<?php
//! MAX_* limits, REQUIRE
echo "<table class='odds'>\n";
echo "<thead><tr><th colspan='2'>" . lang(69) . doc_link(array('sql' => "grant.html#priv_level"));
$i = 0;
foreach ($grants as $object => $grant) {
	echo '<th>' . ($object != "*.*"
		? "<input name='objects[$i]' value='" . h($object) . "' size='10' autocapitalize='off'>"
		: input_hidden("objects[$i]", "*.*") . "*.*"
	); //! separate db, table, columns, PROCEDURE|FUNCTION, routine
	$i++;
}
echo "</thead>\n";

foreach (
	array(
		"" => "",
		"Server Admin" => lang(32),
		"Databases" => lang(35),
		"Tables" => lang(136),
		"Columns" => lang(46),
		"Procedures" => lang(257),
	) as $context => $desc
) {
	foreach ((array) $privileges[$context] as $privilege => $comment) {
		echo "<tr><td" . ($desc ? ">$desc<td" : " colspan='2'") . ' lang="en" title="' . h($comment) . '">' . h($privilege);
		$i = 0;
		foreach ($grants as $object => $grant) {
			$name = "'grants[$i][" . h(strtoupper($privilege)) . "]'";
			$value = $grant[strtoupper($privilege)];
			if ($context == "Server Admin" && $object != (isset($grants["*.*"]) ? "*.*" : ".*")) {
				echo "<td>";
			} elseif (isset($_GET["grant"])) {
				echo "<td><select name=$name><option><option value='1'" . ($value ? " selected" : "") . ">" . lang(258) . "<option value='0'" . ($value == "0" ? " selected" : "") . ">" . lang(259) . "</select>";
			} else {
				echo "<td align='center'><label class='block'>";
				echo "<input type='checkbox' name=$name value='1'" . ($value ? " checked" : "") . ($privilege == "All privileges"
					? " id='grants-$i-all'>" //! uncheck all except grant if all is checked
					: ">" . ($privilege == "Grant option" ? "" : script("qsl('input').onclick = function () { if (this.checked) formUncheck('grants-$i-all'); };")));
				echo "</label>";
			}
			$i++;
		}
	}
}

echo "</table>\n";
?>
<p>
<input type="submit" value="<?php echo lang(14); ?>">
<?php if (isset($_GET["host"])) { ?>
<input type="submit" name="drop" value="<?php echo lang(130); ?>"><?php echo confirm(lang(183, "$USER@$_GET[host]")); ?>
<?php } ?>
<?php echo input_token(); ?>
</form>
<?php
} elseif (isset($_GET["processlist"])) {
	?>
<?php
if (support("kill")) {
	if ($_POST && !$error) {
		$killed = 0;
		foreach ((array) $_POST["kill"] as $val) {
			if (adminer()->killProcess($val)) {
				$killed++;
			}
		}
		queries_redirect(ME . "processlist=", lang(260, $killed), $killed || !$_POST["kill"]);
	}
}

page_header(lang(119), $error);
?>

<form action="" method="post">
<div class="scrollable">
<table class="nowrap checkable odds">
<?php
echo script("mixin(qsl('table'), {onclick: tableClick, ondblclick: partialArg(tableClick, true)});");
// HTML valid because there is always at least one process
$i = -1;
foreach (adminer()->processList() as $i => $row) {
	if (!$i) {
		echo "<thead><tr lang='en'>" . (support("kill") ? "<th>" : "");
		foreach ($row as $key => $val) {
			echo "<th>$key" . doc_link(array(
				'sql' => "show-processlist.html#processlist_" . strtolower($key),
				'pgsql' => "monitoring-stats.html#PG-STAT-ACTIVITY-VIEW",
				'oracle' => "REFRN30223",
			));
		}
		echo "</thead>\n";
	}
	echo "<tr>" . (support("kill") ? "<td>" . checkbox("kill[]", $row[JUSH == "sql" ? "Id" : "pid"], 0) : "");
	foreach ($row as $key => $val) {
		echo "<td>" . (
			(JUSH == "sql" && $key == "Info" && preg_match("~Query|Killed~", $row["Command"]) && $val != "") ||
			(JUSH == "pgsql" && $key == "current_query" && $val != "<IDLE>") ||
			(JUSH == "oracle" && $key == "sql_text" && $val != "")
			? "<code class='jush-" . JUSH . "'>" . shorten_utf8($val, 100, "</code>") . ' <a href="' . h(ME . ($row["db"] != "" ? "db=" . urlencode($row["db"]) . "&" : "") . "sql=" . urlencode($val)) . '">' . lang(261) . '</a>'
			: h($val)
		);
	}
	echo "\n";
}
?>
</table>
</div>
<p>
<?php
if (support("kill")) {
	echo ($i + 1) . "/" . lang(262, max_connections());
	echo "<p><input type='submit' value='" . lang(263) . "'>\n";
}
echo input_token();
?>
</form>
<?php echo script("tableCheck();"); ?>
<?php
} elseif (isset($_GET["select"])) {
	?>
<?php
$TABLE = $_GET["select"];
$table_status = table_status1($TABLE);
$indexes = indexes($TABLE);
$fields = fields($TABLE);
$foreign_keys = column_foreign_keys($TABLE);
$oid = $table_status["Oid"];
$adminer_import = get_settings("adminer_import");

$rights = array(); // privilege => 0
$columns = array(); // selectable columns
$search_columns = array(); // searchable columns
$order_columns = array(); // searchable columns
$text_length = "";
foreach ($fields as $key => $field) {
	$name = adminer()->fieldName($field);
	$name_plain = html_entity_decode(strip_tags($name), ENT_QUOTES);
	if (isset($field["privileges"]["select"]) && $name != "") {
		$columns[$key] = $name_plain;
		if (is_shortable($field)) {
			$text_length = adminer()->selectLengthProcess();
		}
	}
	if (isset($field["privileges"]["where"]) && $name != "") {
		$search_columns[$key] = $name_plain;
	}
	if (isset($field["privileges"]["order"]) && $name != "") {
		$order_columns[$key] = $name_plain;
	}
	$rights += $field["privileges"];
}

list($select, $group) = adminer()->selectColumnsProcess($columns, $indexes);
$select = array_unique($select);
$group = array_unique($group);
$is_group = count($group) < count($select);
$where = adminer()->selectSearchProcess($fields, $indexes);
$order = adminer()->selectOrderProcess($fields, $indexes);
$limit = adminer()->selectLimitProcess();

if ($_GET["val"] && is_ajax()) {
	header("Content-Type: text/plain; charset=utf-8");
	foreach ($_GET["val"] as $unique_idf => $row) {
		$as = convert_field($fields[key($row)]);
		$select = array($as ?: idf_escape(key($row)));
		$where[] = where_check($unique_idf, $fields);
		$return = driver()->select($TABLE, $select, $where, $select);
		if ($return) {
			echo first($return->fetch_row());
		}
	}
	exit;
}

$primary = $unselected = array();
foreach ($indexes as $index) {
	if ($index["type"] == "PRIMARY") {
		$primary = array_flip($index["columns"]);
		$unselected = ($select ? $primary : array());
		foreach ($unselected as $key => $val) {
			if (in_array(idf_escape($key), $select)) {
				unset($unselected[$key]);
			}
		}
		break;
	}
}
if ($oid && !$primary) {
	$primary = $unselected = array($oid => 0);
	$indexes[] = array("type" => "PRIMARY", "columns" => array($oid));
}

if ($_POST && !$error) {
	$where_check = $where;
	if (!$_POST["all"] && is_array($_POST["check"])) {
		$checks = array();
		foreach ($_POST["check"] as $check) {
			$checks[] = where_check($check, $fields);
		}
		$where_check[] = "((" . implode(") OR (", $checks) . "))";
	}
	$where_check = ($where_check ? "\nWHERE " . implode(" AND ", $where_check) : "");
	if ($_POST["export"]) {
		save_settings(array("output" => $_POST["output"], "format" => $_POST["format"]), "adminer_import");
		dump_headers($TABLE);
		adminer()->dumpTable($TABLE, "");
		$from = ($select ? implode(", ", $select) : "*")
			. convert_fields($columns, $fields, $select)
			. "\nFROM " . table($TABLE);
		$group_by = ($group && $is_group ? "\nGROUP BY " . implode(", ", $group) : "") . ($order ? "\nORDER BY " . implode(", ", $order) : "");
		$query = "SELECT $from$where_check$group_by";
		if (is_array($_POST["check"]) && !$primary) {
			$union = array();
			foreach ($_POST["check"] as $val) {
				// where is not unique so OR can't be used
				$union[] = "(SELECT" . limit($from, "\nWHERE " . ($where ? implode(" AND ", $where) . " AND " : "") . where_check($val, $fields) . $group_by, 1) . ")";
			}
			$query = implode(" UNION ALL ", $union);
		}
		adminer()->dumpData($TABLE, "table", $query);
		adminer()->dumpFooter();
		exit;
	}

	if (!adminer()->selectEmailProcess($where, $foreign_keys)) {
		if ($_POST["save"] || $_POST["delete"]) { // edit
			$result = true;
			$affected = 0;
			$set = array();
			if (!$_POST["delete"]) {
				foreach ($_POST["fields"] as $name => $val) {
					$val = process_input($fields[$name]);
					if ($val !== null && ($_POST["clone"] || $val !== false)) {
						$set[idf_escape($name)] = ($val !== false ? $val : idf_escape($name));
					}
				}
			}
			if ($_POST["delete"] || $set) {
				$query = ($_POST["clone"] ? "INTO " . table($TABLE) . " (" . implode(", ", array_keys($set)) . ")\nSELECT " . implode(", ", $set) . "\nFROM " . table($TABLE) : "");
				if ($_POST["all"] || ($primary && is_array($_POST["check"])) || $is_group) {
					$result = ($_POST["delete"]
						? driver()->delete($TABLE, $where_check)
						: ($_POST["clone"]
							? queries("INSERT $query$where_check" . driver()->insertReturning($TABLE))
							: driver()->update($TABLE, $set, $where_check)
						)
					);
					$affected = connection()->affected_rows;
					if (is_object($result)) { // PostgreSQL with RETURNING fills num_rows
						$affected += $result->num_rows;
					}
				} else {
					foreach ((array) $_POST["check"] as $val) {
						// where is not unique so OR can't be used
						$where2 = "\nWHERE " . ($where ? implode(" AND ", $where) . " AND " : "") . where_check($val, $fields);
						$result = ($_POST["delete"]
							? driver()->delete($TABLE, $where2, 1)
							: ($_POST["clone"]
								? queries("INSERT" . limit1($TABLE, $query, $where2))
								: driver()->update($TABLE, $set, $where2, 1)
							)
						);
						if (!$result) {
							break;
						}
						$affected += connection()->affected_rows;
					}
				}
			}
			$message = lang(264, $affected);
			if ($_POST["clone"] && $result && $affected == 1) {
				$last_id = last_id($result);
				if ($last_id) {
					$message = lang(176, " $last_id");
				}
			}
			queries_redirect(remove_from_uri($_POST["all"] && $_POST["delete"] ? "page" : ""), $message, $result);
			if (!$_POST["delete"]) {
				$post_fields = (array) $_POST["fields"];
				edit_form($TABLE, array_intersect_key($fields, $post_fields), $post_fields, !$_POST["clone"], $error);
				page_footer();
				exit;
			}

		} elseif (!$_POST["import"]) { // modify
			if (!$_POST["val"]) {
				$error = lang(265);
			} else {
				$result = true;
				$affected = 0;
				foreach ($_POST["val"] as $unique_idf => $row) {
					$set = array();
					foreach ($row as $key => $val) {
						$key = bracket_escape($key, true); // true - back
						$set[idf_escape($key)] = (preg_match('~char|text~', $fields[$key]["type"]) || $val != "" ? adminer()->processInput($fields[$key], $val) : "NULL");
					}
					$result = driver()->update(
						$TABLE,
						$set,
						" WHERE " . ($where ? implode(" AND ", $where) . " AND " : "") . where_check($unique_idf, $fields),
						($is_group || $primary ? 0 : 1),
						" "
					);
					if (!$result) {
						break;
					}
					$affected += connection()->affected_rows;
				}
				queries_redirect(remove_from_uri(), lang(264, $affected), $result);
			}

		} elseif (!is_string($file = get_file("csv_file", true))) {
			$error = upload_error($file);
		} elseif (!preg_match('~~u', $file)) {
			$error = lang(266);
		} else {
			save_settings(array("output" => $adminer_import["output"], "format" => $_POST["separator"]), "adminer_import");
			$result = true;
			$cols = array_keys($fields);
			preg_match_all('~(?>"[^"]*"|[^"\r\n]+)+~', $file, $matches);
			$affected = count($matches[0]);
			driver()->begin();
			$separator = ($_POST["separator"] == "csv" ? "," : ($_POST["separator"] == "tsv" ? "\t" : ";"));
			$rows = array();
			foreach ($matches[0] as $key => $val) {
				preg_match_all("~((?>\"[^\"]*\")+|[^$separator]*)$separator~", $val . $separator, $matches2);
				if (!$key && !array_diff($matches2[1], $cols)) { //! doesn't work with column names containing ",\n
					// first row corresponds to column names - use it for table structure
					$cols = $matches2[1];
					$affected--;
				} else {
					$set = array();
					foreach ($matches2[1] as $i => $col) {
						$set[idf_escape($cols[$i])] = ($col == "" && $fields[$cols[$i]]["null"] ? "NULL" : q(preg_match('~^".*"$~s', $col) ? str_replace('""', '"', substr($col, 1, -1)) : $col));
					}
					$rows[] = $set;
				}
			}
			$result = (!$rows || driver()->insertUpdate($TABLE, $rows, $primary));
			if ($result) {
				driver()->commit();
			}
			queries_redirect(remove_from_uri("page"), lang(267, $affected), $result);
			driver()->rollback(); // after queries_redirect() to not overwrite error

		}
	}
}

$table_name = adminer()->tableName($table_status);
if (is_ajax()) {
	page_headers();
	ob_start();
} else {
	page_header(lang(51) . ": $table_name", $error);
}

$set = null;
if (isset($rights["insert"]) || !support("table")) {
	$params = array();
	foreach ((array) $_GET["where"] as $val) {
		if (
			isset($foreign_keys[$val["col"]]) && count($foreign_keys[$val["col"]]) == 1
			&& ($val["op"] == "=" || (!$val["op"] && (is_array($val["val"]) || !preg_match('~[_%]~', $val["val"])))) // LIKE in Editor
		) {
			$params["set" . "[" . bracket_escape($val["col"]) . "]"] = $val["val"];
		}
	}

	$set = $params ? "&" . http_build_query($params) : "";
}
adminer()->selectLinks($table_status, $set);

if (!$columns && support("table")) {
	echo "<p class='error'>" . lang(268) . ($fields ? "." : ": " . error()) . "\n";
} else {
	echo "<form action='' id='form'>\n";
	echo "<div style='display: none;'>";
	hidden_fields_get();
	echo (DB != "" ? input_hidden("db", DB) . (isset($_GET["ns"]) ? input_hidden("ns", $_GET["ns"]) : "") : ""); // not used in Editor
	echo input_hidden("select", $TABLE);
	echo "</div>\n";
	adminer()->selectColumnsPrint($select, $columns);
	adminer()->selectSearchPrint($where, $search_columns, $indexes);
	adminer()->selectOrderPrint($order, $order_columns, $indexes);
	adminer()->selectLimitPrint($limit);
	adminer()->selectLengthPrint($text_length);
	adminer()->selectActionPrint($indexes);
	echo "</form>\n";

	$page = $_GET["page"];
	$found_rows = null;
	if ($page == "last") {
		$found_rows = get_val(count_rows($TABLE, $where, $is_group, $group));
		$page = floor(max(0, intval($found_rows) - 1) / $limit);
	}

	$select2 = $select;
	$group2 = $group;
	if (!$select2) {
		$select2[] = "*";
		$convert_fields = convert_fields($columns, $fields, $select);
		if ($convert_fields) {
			$select2[] = substr($convert_fields, 2);
		}
	}
	foreach ($select as $key => $val) {
		$field = $fields[idf_unescape($val)];
		if ($field && ($as = convert_field($field))) {
			$select2[$key] = "$as AS $val";
		}
	}
	if (!$is_group && $unselected) {
		foreach ($unselected as $key => $val) {
			$select2[] = idf_escape($key);
			if ($group2) {
				$group2[] = idf_escape($key);
			}
		}
	}
	$result = driver()->select($TABLE, $select2, $where, $group2, $order, $limit, $page, true);

	if (!$result) {
		echo "<p class='error'>" . error() . "\n";
	} else {
		if (JUSH == "mssql" && $page) {
			$result->seek($limit * $page);
		}
		$email_fields = array();
		echo "<form action='' method='post' enctype='multipart/form-data'>\n";
		$rows = array();
		while ($row = $result->fetch_assoc()) {
			if ($page && JUSH == "oracle") {
				unset($row["RNUM"]);
			}
			$rows[] = $row;
		}

		// use count($rows) without LIMIT, COUNT(*) without grouping, FOUND_ROWS otherwise (slowest)
		if ($_GET["page"] != "last" && $limit && $group && $is_group && JUSH == "sql") {
			$found_rows = get_val(" SELECT FOUND_ROWS()"); // space to allow mysql.trace_mode
		}

		if (!$rows) {
			echo "<p class='message'>" . lang(12) . "\n";
		} else {
			$backward_keys = adminer()->backwardKeys($TABLE, $table_name);

			echo "<div class='scrollable'>";
			echo "<table id='table' class='nowrap checkable odds'>";
			echo script("mixin(qs('#table'), {onclick: tableClick, ondblclick: partialArg(tableClick, true), onkeydown: editingKeydown});");
			echo "<thead><tr>" . (!$group && $select
				? ""
				: "<td><input type='checkbox' id='all-page' class='jsonly'>" . script("qs('#all-page').onclick = partial(formCheck, /check/);", "")
					. " <a href='" . h($_GET["modify"] ? remove_from_uri("modify") : $_SERVER["REQUEST_URI"] . "&modify=1") . "'>" . lang(269) . "</a>");
			$names = array();
			$functions = array();
			reset($select);
			$rank = 1;
			foreach ($rows[0] as $key => $val) {
				if (!isset($unselected[$key])) {
					/** @var array{fun?:string, col?:string} */
					$val = idx($_GET["columns"], key($select)) ?: array();
					$field = $fields[$select ? ($val ? $val["col"] : current($select)) : $key];
					$name = ($field ? adminer()->fieldName($field, $rank) : ($val["fun"] ? "*" : h($key)));
					if ($name != "") {
						$rank++;
						$names[$key] = $name;
						$column = idf_escape($key);
						$href = remove_from_uri('(order|desc)[^=]*|page') . '&order%5B0%5D=' . urlencode($key);
						$desc = "&desc%5B0%5D=1";
						echo "<th id='th[" . h(bracket_escape($key)) . "]'>" . script("mixin(qsl('th'), {onmouseover: partial(columnMouse), onmouseout: partial(columnMouse, ' hidden')});", "");
						$fun = apply_sql_function($val["fun"], $name); //! columns looking like functions
						$sortable = isset($field["privileges"]["order"]) || $fun;
						echo ($sortable ? "<a href='" . h($href . ($order[0] == $column || $order[0] == $key ? $desc : '')) . "'>$fun</a>" : $fun); // $order[0] == $key - COUNT(*)
						echo "<span class='column hidden'>";
						if ($sortable) {
							echo "<a href='" . h($href . $desc) . "' title='" . lang(57) . "' class='text'> â†“</a>";
						}
						if (!$val["fun"] && isset($field["privileges"]["where"])) {
							echo '<a href="#fieldset-search" title="' . lang(54) . '" class="text jsonly"> =</a>';
							echo script("qsl('a').onclick = partial(selectSearch, '" . js_escape($key) . "');");
						}
						echo "</span>";
					}
					$functions[$key] = $val["fun"];
					next($select);
				}
			}

			$lengths = array();
			if ($_GET["modify"]) {
				foreach ($rows as $row) {
					foreach ($row as $key => $val) {
						$lengths[$key] = max($lengths[$key], min(40, strlen(utf8_decode($val))));
					}
				}
			}

			echo ($backward_keys ? "<th>" . lang(270) : "") . "</thead>\n";

			if (is_ajax()) {
				ob_end_clean();
			}

			foreach (adminer()->rowDescriptions($rows, $foreign_keys) as $n => $row) {
				$unique_array = unique_array($rows[$n], $indexes);
				if (!$unique_array) {
					$unique_array = array();
					reset($select);
					foreach ($rows[$n] as $key => $val) {
						if (!preg_match('~^(COUNT|AVG|GROUP_CONCAT|MAX|MIN|SUM)\(~', current($select))) {
							$unique_array[$key] = $val;
						}
						next($select);
					}
				}
				$unique_idf = "";
				foreach ($unique_array as $key => $val) {
					$field = (array) $fields[$key];
					if ((JUSH == "sql" || JUSH == "pgsql") && preg_match('~char|text|enum|set~', $field["type"]) && strlen($val) > 64) {
						$key = (strpos($key, '(') ? $key : idf_escape($key)); //! columns looking like functions
						$key = "MD5(" . (JUSH != 'sql' || preg_match("~^utf8~", $field["collation"]) ? $key : "CONVERT($key USING " . charset(connection()) . ")") . ")";
						$val = md5($val);
					}
					$unique_idf .= "&" . ($val !== null ? urlencode("where[" . bracket_escape($key) . "]") . "=" . urlencode($val === false ? "f" : $val) : "null%5B%5D=" . urlencode($key));
				}
				echo "<tr>" . (!$group && $select ? "" : "<td>"
					. checkbox("check[]", substr($unique_idf, 1), in_array(substr($unique_idf, 1), (array) $_POST["check"]))
					. ($is_group || information_schema(DB) ? "" : " <a href='" . h(ME . "edit=" . urlencode($TABLE) . $unique_idf) . "' class='edit'>" . lang(271) . "</a>")
				);

				reset($select);
				foreach ($row as $key => $val) {
					if (isset($names[$key])) {
						$column = current($select);
						$field = (array) $fields[$key];
						$val = driver()->value($val, $field);
						if ($val != "" && (!isset($email_fields[$key]) || $email_fields[$key] != "")) {
							$email_fields[$key] = (is_mail($val) ? $names[$key] : ""); //! filled e-mails can be contained on other pages
						}

						$link = "";
						if (is_blob($field) && $val != "") {
							$link = ME . 'download=' . urlencode($TABLE) . '&field=' . urlencode($key) . $unique_idf;
						}
						if (!$link && $val !== null) { // link related items
							foreach ((array) $foreign_keys[$key] as $foreign_key) {
								if (count($foreign_keys[$key]) == 1 || end($foreign_key["source"]) == $key) {
									$link = "";
									foreach ($foreign_key["source"] as $i => $source) {
										$link .= where_link($i, $foreign_key["target"][$i], $rows[$n][$source]);
									}
									$link = ($foreign_key["db"] != "" ? preg_replace('~([?&]db=)[^&]+~', '\1' . urlencode($foreign_key["db"]), ME) : ME) . 'select=' . urlencode($foreign_key["table"]) . $link; // InnoDB supports non-UNIQUE keys
									if ($foreign_key["ns"]) {
										$link = preg_replace('~([?&]ns=)[^&]+~', '\1' . urlencode($foreign_key["ns"]), $link);
									}
									if (count($foreign_key["source"]) == 1) {
										break;
									}
								}
							}
						}
						if ($column == "COUNT(*)") {
							$link = ME . "select=" . urlencode($TABLE);
							$i = 0;
							foreach ((array) $_GET["where"] as $v) {
								if (!array_key_exists($v["col"], $unique_array)) {
									$link .= where_link($i++, $v["col"], $v["val"], $v["op"]);
								}
							}
							foreach ($unique_array as $k => $v) {
								$link .= where_link($i++, $k, $v);
							}
						}

						$html = select_value($val, $link, $field, $text_length);
						$id = h("val[$unique_idf][" . bracket_escape($key) . "]");
						$posted = idx(idx($_POST["val"], $unique_idf), bracket_escape($key));
						$editable = !is_array($row[$key]) && is_utf8($html) && $rows[$n][$key] == $row[$key] && !$functions[$key] && !$field["generated"];
						$type = (preg_match('~^(AVG|MIN|MAX)\((.+)\)~', $column, $match) ? $fields[idf_unescape($match[2])]["type"] : $field["type"]);
						$text = preg_match('~text|json|lob~', $type);
						$is_number = preg_match(number_type(), $type) || preg_match('~^(CHAR_LENGTH|ROUND|FLOOR|CEIL|TIME_TO_SEC|COUNT|SUM)\(~', $column);
						echo "<td id='$id'" . ($is_number && ($val === null || is_numeric(strip_tags($html)) || $type == "money") ? " class='number'" : "");
						if (($_GET["modify"] && $editable && $val !== null) || $posted !== null) {
							$h_value = h($posted !== null ? $posted : $row[$key]);
							echo ">" . ($text ? "<textarea name='$id' cols='30' rows='" . (substr_count($row[$key], "\n") + 1) . "'>$h_value</textarea>" : "<input name='$id' value='$h_value' size='$lengths[$key]'>");
						} else {
							$long = strpos($html, "<i>â€¦</i>");
							echo " data-text='" . ($long ? 2 : ($text ? 1 : 0)) . "'"
								. ($editable ? "" : " data-warning='" . h(lang(272)) . "'")
								. ">$html"
							;
						}
					}
					next($select);
				}

				if ($backward_keys) {
					echo "<td>";
				}
				adminer()->backwardKeysPrint($backward_keys, $rows[$n]);
				echo "</tr>\n"; // close to allow white-space: pre
			}

			if (is_ajax()) {
				exit;
			}
			echo "</table>\n";
			echo "</div>\n";
		}

		if (!is_ajax()) {
			if ($rows || $page) {
				$exact_count = true;
				if ($_GET["page"] != "last") {
					if (!$limit || (count($rows) < $limit && ($rows || !$page))) {
						$found_rows = ($page ? $page * $limit : 0) + count($rows);
					} elseif (JUSH != "sql" || !$is_group) {
						$found_rows = ($is_group ? false : found_rows($table_status, $where));
						if (intval($found_rows) < max(1e4, 2 * ($page + 1) * $limit)) {
							// slow with big tables
							$found_rows = first(slow_query(count_rows($TABLE, $where, $is_group, $group)));
						} else {
							$exact_count = false;
						}
					}
				}

				$pagination = ($limit && ($found_rows === false || $found_rows > $limit || $page));
				if ($pagination) {
					echo (($found_rows === false ? count($rows) + 1 : $found_rows - $page * $limit) > $limit
						? '<p><a href="' . h(remove_from_uri("page") . "&page=" . ($page + 1)) . '" class="loadmore">' . lang(273) . '</a>'
							. script("qsl('a').onclick = partial(selectLoadMore, $limit, '" . lang(274) . "â€¦');", "")
						: ''
					);
					echo "\n";
				}

				echo "<div class='footer'><div>\n";
				if ($pagination) {
					// display first, previous 4, next 4 and last page
					$max_page = ($found_rows === false
						? $page + (count($rows) >= $limit ? 2 : 1)
						: floor(($found_rows - 1) / $limit)
					);
					echo "<fieldset>";
					if (JUSH != "simpledb") {
						echo "<legend><a href='" . h(remove_from_uri("page")) . "'>" . lang(275) . "</a></legend>";
						echo script("qsl('a').onclick = function () { pageClick(this.href, +prompt('" . lang(275) . "', '" . ($page + 1) . "')); return false; };");
						echo pagination(0, $page) . ($page > 5 ? " â€¦" : "");
						for ($i = max(1, $page - 4); $i < min($max_page, $page + 5); $i++) {
							echo pagination($i, $page);
						}
						if ($max_page > 0) {
							echo ($page + 5 < $max_page ? " â€¦" : "");
							echo ($exact_count && $found_rows !== false
								? pagination($max_page, $page)
								: " <a href='" . h(remove_from_uri("page") . "&page=last") . "' title='~$max_page'>" . lang(276) . "</a>"
							);
						}
					} else {
						echo "<legend>" . lang(275) . "</legend>";
						echo pagination(0, $page) . ($page > 1 ? " â€¦" : "");
						echo ($page ? pagination($page, $page) : "");
						echo ($max_page > $page ? pagination($page + 1, $page) . ($max_page > $page + 1 ? " â€¦" : "") : "");
					}
					echo "</fieldset>\n";
				}

				echo "<fieldset>";
				echo "<legend>" . lang(277) . "</legend>";
				$display_rows = ($exact_count ? "" : "~ ") . $found_rows;
				$onclick = "const checked = formChecked(this, /check/); selectCount('selected', this.checked ? '$display_rows' : checked); selectCount('selected2', this.checked || !checked ? '$display_rows' : checked);";
				echo checkbox("all", 1, 0, ($found_rows !== false ? ($exact_count ? "" : "~ ") . lang(157, $found_rows) : ""), $onclick) . "\n";
				echo "</fieldset>\n";

				if (adminer()->selectCommandPrint()) {
					?>
<fieldset<?php echo ($_GET["modify"] ? '' : ' class="jsonly"'); ?>><legend><?php echo lang(269); ?></legend><div>
<input type="submit" value="<?php echo lang(14); ?>"<?php echo ($_GET["modify"] ? '' : ' title="' . lang(265) . '"'); ?>>
</div></fieldset>
<fieldset><legend><?php echo lang(129); ?> <span id="selected"></span></legend><div>
<input type="submit" name="edit" value="<?php echo lang(10); ?>">
<input type="submit" name="clone" value="<?php echo lang(261); ?>">
<input type="submit" name="delete" value="<?php echo lang(18); ?>"><?php echo confirm(); ?>
</div></fieldset>
<?php
				}

				$format = adminer()->dumpFormat();
				foreach ((array) $_GET["columns"] as $column) {
					if ($column["fun"]) {
						unset($format['sql']);
						break;
					}
				}
				if ($format) {
					print_fieldset("export", lang(74) . " <span id='selected2'></span>");
					$output = adminer()->dumpOutput();
					echo ($output ? html_select("output", $output, $adminer_import["output"]) . " " : "");
					echo html_select("format", $format, $adminer_import["format"]);
					echo " <input type='submit' name='export' value='" . lang(74) . "'>\n";
					echo "</div></fieldset>\n";
				}

				adminer()->selectEmailPrint(array_filter($email_fields, 'strlen'), $columns);
				echo "</div></div>\n";
			}

			if (adminer()->selectImportPrint()) {
				echo "<p>";
				echo "<a href='#import'>" . lang(73) . "</a>";
				echo script("qsl('a').onclick = partial(toggle, 'import');", "");
				echo "<span id='import'" . ($_POST["import"] ? "" : " class='hidden'") . ">: ";
				echo "<input type='file' name='csv_file'> ";
				echo html_select("separator", array("csv" => "CSV,", "csv;" => "CSV;", "tsv" => "TSV"), $adminer_import["format"]);
				echo " <input type='submit' name='import' value='" . lang(73) . "'>";
				echo "</span>";
			}

			echo input_token();
			echo "</form>\n";
			echo (!$group && $select ? "" : script("tableCheck();"));
		}
	}
}

if (is_ajax()) {
	ob_end_clean();
	exit;
}

} elseif (isset($_GET["variables"])) {
	?>
<?php
$status = isset($_GET["status"]);
page_header($status ? lang(121) : lang(120));

$variables = ($status ? show_status() : show_variables());
if (!$variables) {
	echo "<p class='message'>" . lang(12) . "\n";
} else {
	echo "<table>\n";
	foreach ($variables as $row) {
		echo "<tr>";
		$key = array_shift($row);
		echo "<th><code class='jush-" . JUSH . ($status ? "status" : "set") . "'>" . h($key) . "</code>";
		foreach ($row as $val) {
			echo "<td>" . nl_br(h($val));
		}
	}
	echo "</table>\n";
}

} elseif (isset($_GET["script"])) {
	?>
<?php
header("Content-Type: text/javascript; charset=utf-8");

if ($_GET["script"] == "db") {
	$sums = array("Data_length" => 0, "Index_length" => 0, "Data_free" => 0);
	foreach (table_status() as $name => $table_status) {
		json_row("Comment-$name", h($table_status["Comment"]));
		if (!is_view($table_status) || preg_match('~materialized~i', $table_status["Engine"])) {
			foreach (array("Engine", "Collation") as $key) {
				json_row("$key-$name", h($table_status[$key]));
			}
			foreach ($sums + array("Auto_increment" => 0, "Rows" => 0) as $key => $val) {
				if ($table_status[$key] != "") {
					$val = format_number($table_status[$key]);
					if ($val >= 0) {
						json_row("$key-$name", ($key == "Rows" && $val && $table_status["Engine"] == (JUSH == "pgsql" ? "table" : "InnoDB")
							? "~ $val"
							: $val
						));
					}
					if (isset($sums[$key])) {
						// ignore innodb_file_per_table because it is not active for tables created before it was enabled
						$sums[$key] += ($table_status["Engine"] != "InnoDB" || $key != "Data_free" ? $table_status[$key] : 0);
					}
				} elseif (array_key_exists($key, $table_status)) {
					json_row("$key-$name", "?");
				}
			}
		}
	}
	foreach ($sums as $key => $val) {
		json_row("sum-$key", format_number($val));
	}
	json_row("");

} elseif ($_GET["script"] == "kill") {
	connection()->query("KILL " . number($_POST["kill"]));

} else { // connect
	foreach (count_tables(adminer()->databases()) as $db => $val) {
		json_row("tables-$db", $val);
		json_row("size-$db", db_size($db));
	}
	json_row("");
}

exit; // don't print footer

} else {
	?>
<?php
$tables_views = array_merge((array) $_POST["tables"], (array) $_POST["views"]);

if ($tables_views && !$error && !$_POST["search"]) {
	$result = true;
	$message = "";
	if (JUSH == "sql" && $_POST["tables"] && count($_POST["tables"]) > 1 && ($_POST["drop"] || $_POST["truncate"] || $_POST["copy"])) {
		queries("SET foreign_key_checks = 0"); // allows to truncate or drop several tables at once
	}

	if ($_POST["truncate"]) {
		if ($_POST["tables"]) {
			$result = truncate_tables($_POST["tables"]);
		}
		$message = lang(278);
	} elseif ($_POST["move"]) {
		$result = move_tables((array) $_POST["tables"], (array) $_POST["views"], $_POST["target"]);
		$message = lang(279);
	} elseif ($_POST["copy"]) {
		$result = copy_tables((array) $_POST["tables"], (array) $_POST["views"], $_POST["target"]);
		$message = lang(280);
	} elseif ($_POST["drop"]) {
		if ($_POST["views"]) {
			$result = drop_views($_POST["views"]);
		}
		if ($result && $_POST["tables"]) {
			$result = drop_tables($_POST["tables"]);
		}
		$message = lang(281);
	} elseif (JUSH == "sqlite" && $_POST["check"]) {
		foreach ((array) $_POST["tables"] as $table) {
			foreach (get_rows("PRAGMA integrity_check(" . q($table) . ")") as $row) {
				$message .= "<b>" . h($table) . "</b>: " . h($row["integrity_check"]) . "<br>";
			}
		}
	} elseif (JUSH != "sql") {
		$result = (JUSH == "sqlite"
			? queries("VACUUM")
			: apply_queries("VACUUM" . ($_POST["optimize"] ? "" : " ANALYZE"), $_POST["tables"])
		);
		$message = lang(282);
	} elseif (!$_POST["tables"]) {
		$message = lang(9);
	} elseif ($result = queries(($_POST["optimize"] ? "OPTIMIZE" : ($_POST["check"] ? "CHECK" : ($_POST["repair"] ? "REPAIR" : "ANALYZE"))) . " TABLE " . implode(", ", array_map('Adminer\idf_escape', $_POST["tables"])))) {
		while ($row = $result->fetch_assoc()) {
			$message .= "<b>" . h($row["Table"]) . "</b>: " . h($row["Msg_text"]) . "<br>";
		}
	}

	queries_redirect(substr(ME, 0, -1), $message, $result);
}

page_header(($_GET["ns"] == "" ? lang(35) . ": " . h(DB) : lang(77) . ": " . h($_GET["ns"])), $error, true);

if (adminer()->homepage()) {
	if ($_GET["ns"] !== "") {
		echo "<h3 id='tables-views'>" . lang(283) . "</h3>\n";
		$tables_list = tables_list();
		if (!$tables_list) {
			echo "<p class='message'>" . lang(9) . "\n";
		} else {
			echo "<form action='' method='post'>\n";
			if (support("table")) {
				echo "<fieldset><legend>" . lang(284) . " <span id='selected2'></span></legend><div>";
				echo html_select("op", adminer()->operators(), idx($_POST, "op", JUSH == "elastic" ? "should" : "LIKE %%"));
				echo " <input type='search' name='query' value='" . h($_POST["query"]) . "'>";
				echo script("qsl('input').onkeydown = partialArg(bodyKeydown, 'search');", "");
				echo " <input type='submit' name='search' value='" . lang(54) . "'>\n";
				echo "</div></fieldset>\n";
				if ($_POST["search"] && $_POST["query"] != "") {
					$_GET["where"][0]["op"] = $_POST["op"];
					search_tables();
				}
			}
			echo "<div class='scrollable'>\n";
			echo "<table class='nowrap checkable odds'>\n";
			echo script("mixin(qsl('table'), {onclick: tableClick, ondblclick: partialArg(tableClick, true)});");
			echo '<thead><tr class="wrap">';
			echo '<td><input id="check-all" type="checkbox" class="jsonly">' . script("qs('#check-all').onclick = partial(formCheck, /^(tables|views)\[/);", "");
			echo '<th>' . lang(136);
			echo '<td>' . lang(285) . doc_link(array('sql' => 'storage-engines.html'));
			echo '<td>' . lang(125) . doc_link(array('sql' => 'charset-charsets.html', 'mariadb' => 'supported-character-sets-and-collations/'));
			echo '<td>' . lang(286) . doc_link(array('sql' => 'show-table-status.html', 'pgsql' => 'functions-admin.html#FUNCTIONS-ADMIN-DBOBJECT', 'oracle' => 'REFRN20286'));
			echo '<td>' . lang(287) . doc_link(array('sql' => 'show-table-status.html', 'pgsql' => 'functions-admin.html#FUNCTIONS-ADMIN-DBOBJECT'));
			echo '<td>' . lang(288) . doc_link(array('sql' => 'show-table-status.html'));
			echo '<td>' . lang(49) . doc_link(array('sql' => 'example-auto-increment.html', 'mariadb' => 'auto_increment/'));
			echo '<td>' . lang(289) . doc_link(array('sql' => 'show-table-status.html', 'pgsql' => 'catalog-pg-class.html#CATALOG-PG-CLASS', 'oracle' => 'REFRN20286'));
			echo (support("comment") ? '<td>' . lang(48) . doc_link(array('sql' => 'show-table-status.html', 'pgsql' => 'functions-info.html#FUNCTIONS-INFO-COMMENT-TABLE')) : '');
			echo "</thead>\n";

			$tables = 0;
			foreach ($tables_list as $name => $type) {
				$view = ($type !== null && !preg_match('~table|sequence~i', $type));
				$id = h("Table-" . $name);
				echo '<tr><td>' . checkbox(($view ? "views[]" : "tables[]"), $name, in_array("$name", $tables_views, true), "", "", "", $id); // "$name" to check numeric table names
				echo '<th>' . (support("table") || support("indexes") ? "<a href='" . h(ME) . "table=" . urlencode($name) . "' title='" . lang(40) . "' id='$id'>" . h($name) . '</a>' : h($name));
				if ($view && !preg_match('~materialized~i', $type)) {
					$title = lang(135);
					echo '<td colspan="6">' . (support("view") ? "<a href='" . h(ME) . "view=" . urlencode($name) . "' title='" . lang(42) . "'>$title</a>" : $title);
					echo '<td align="right"><a href="' . h(ME) . "select=" . urlencode($name) . '" title="' . lang(39) . '">?</a>';
				} else {
					foreach (
						array(
							"Engine" => array(),
							"Collation" => array(),
							"Data_length" => array("create", lang(41)),
							"Index_length" => array("indexes", lang(139)),
							"Data_free" => array("edit", lang(43)),
							"Auto_increment" => array("auto_increment=1&create", lang(41)),
							"Rows" => array("select", lang(39)),
						) as $key => $link
					) {
						$id = " id='$key-" . h($name) . "'";
						echo ($link ? "<td align='right'>" . (support("table") || $key == "Rows" || (support("indexes") && $key != "Data_length")
							? "<a href='" . h(ME . "$link[0]=") . urlencode($name) . "'$id title='$link[1]'>?</a>"
							: "<span$id>?</span>"
						) : "<td id='$key-" . h($name) . "'>");
					}
					$tables++;
				}
				echo (support("comment") ? "<td id='Comment-" . h($name) . "'>" : "");
				echo "\n";
			}

			echo "<tr><td><th>" . lang(262, count($tables_list));
			echo "<td>" . h(JUSH == "sql" ? get_val("SELECT @@default_storage_engine") : "");
			echo "<td>" . h(db_collation(DB, collations()));
			foreach (array("Data_length", "Index_length", "Data_free") as $key) {
				echo "<td align='right' id='sum-$key'>";
			}
			echo "\n";

			echo "</table>\n";
			echo script("ajaxSetHtml('" . js_escape(ME) . "script=db');");
			echo "</div>\n";
			if (!information_schema(DB)) {
				echo "<div class='footer'><div>\n";
				$vacuum = "<input type='submit' value='" . lang(290) . "'> " . on_help("'VACUUM'");
				$optimize = "<input type='submit' name='optimize' value='" . lang(291) . "'> " . on_help(JUSH == "sql" ? "'OPTIMIZE TABLE'" : "'VACUUM OPTIMIZE'");
				echo "<fieldset><legend>" . lang(129) . " <span id='selected'></span></legend><div>"
				. (JUSH == "sqlite" ? $vacuum . "<input type='submit' name='check' value='" . lang(292) . "'> " . on_help("'PRAGMA integrity_check'")
				: (JUSH == "pgsql" ? $vacuum . $optimize
				: (JUSH == "sql" ? "<input type='submit' value='" . lang(293) . "'> " . on_help("'ANALYZE TABLE'")
					. $optimize
					. "<input type='submit' name='check' value='" . lang(292) . "'> " . on_help("'CHECK TABLE'")
					. "<input type='submit' name='repair' value='" . lang(294) . "'> " . on_help("'REPAIR TABLE'")
				: "")))
				. "<input type='submit' name='truncate' value='" . lang(295) . "'> " . on_help(JUSH == "sqlite" ? "'DELETE'" : "'TRUNCATE" . (JUSH == "pgsql" ? "'" : " TABLE'")) . confirm()
				. "<input type='submit' name='drop' value='" . lang(130) . "'>" . on_help("'DROP TABLE'") . confirm() . "\n";
				$databases = (support("scheme") ? adminer()->schemas() : adminer()->databases());
				echo "</div></fieldset>\n";
				$script = "";
				if (count($databases) != 1 && JUSH != "sqlite") {
					echo "<fieldset><legend>" . lang(296) . " <span id='selected3'></span></legend><div>";
					$db = (isset($_POST["target"]) ? $_POST["target"] : (support("scheme") ? $_GET["ns"] : DB));
					echo ($databases ? html_select("target", $databases, $db) : '<input name="target" value="' . h($db) . '" autocapitalize="off">');
					echo "</label> <input type='submit' name='move' value='" . lang(297) . "'>";
					echo (support("copy") ? " <input type='submit' name='copy' value='" . lang(298) . "'> " . checkbox("overwrite", 1, $_POST["overwrite"], lang(299)) : "");
					echo "</div></fieldset>\n";
					$script = " selectCount('selected3', formChecked(this, /^(tables|views)\[/));";
				}
				echo "<input type='hidden' name='all' value=''>"; // used by trCheck()
				echo script("qsl('input').onclick = function () { selectCount('selected', formChecked(this, /^(tables|views)\[/));"
					. (support("table") ? " selectCount('selected2', formChecked(this, /^tables\[/) || $tables);" : "")
					. "$script }")
				;
				echo input_token();
				echo "</div></div>\n";
			}
			echo "</form>\n";
			echo script("tableCheck();");
		}

		echo "<p class='links'><a href='" . h(ME) . "create='>" . lang(75) . "</a>\n";
		echo (support("view") ? "<a href='" . h(ME) . "view='>" . lang(215) . "</a>\n" : "");

		if (support("routine")) {
			echo "<h3 id='routines'>" . lang(70) . "</h3>\n";
			$routines = routines();
			if ($routines) {
				echo "<table class='odds'>\n";
				echo '<thead><tr><th>' . lang(193) . '<td>' . lang(47) . '<td>' . lang(232) . "<td></thead>\n";
				foreach ($routines as $row) {
					$name = ($row["SPECIFIC_NAME"] == $row["ROUTINE_NAME"] ? "" : "&name=" . urlencode($row["ROUTINE_NAME"])); // not computed on the pages to be able to print the header first
					echo '<tr>';
					echo '<th><a href="' . h(ME . ($row["ROUTINE_TYPE"] != "PROCEDURE" ? 'callf=' : 'call=') . urlencode($row["SPECIFIC_NAME"]) . $name) . '">' . h($row["ROUTINE_NAME"]) . '</a>';
					echo '<td>' . h($row["ROUTINE_TYPE"]);
					echo '<td>' . h($row["DTD_IDENTIFIER"]);
					echo '<td><a href="' . h(ME . ($row["ROUTINE_TYPE"] != "PROCEDURE" ? 'function=' : 'procedure=') . urlencode($row["SPECIFIC_NAME"]) . $name) . '">' . lang(142) . "</a>";
				}
				echo "</table>\n";
			}
			echo '<p class="links">'
				. (support("procedure") ? '<a href="' . h(ME) . 'procedure=">' . lang(231) . '</a>' : '')
				. '<a href="' . h(ME) . 'function=">' . lang(230) . "</a>\n"
			;
		}

		if (support("sequence")) {
			echo "<h3 id='sequences'>" . lang(71) . "</h3>\n";
			$sequences = get_vals("SELECT sequence_name FROM information_schema.sequences WHERE sequence_schema = current_schema() ORDER BY sequence_name");
			if ($sequences) {
				echo "<table class='odds'>\n";
				echo "<thead><tr><th>" . lang(193) . "</thead>\n";
				foreach ($sequences as $val) {
					echo "<tr><th><a href='" . h(ME) . "sequence=" . urlencode($val) . "'>" . h($val) . "</a>\n";
				}
				echo "</table>\n";
			}
			echo "<p class='links'><a href='" . h(ME) . "sequence='>" . lang(237) . "</a>\n";
		}

		if (support("type")) {
			echo "<h3 id='user-types'>" . lang(6) . "</h3>\n";
			$user_types = types();
			if ($user_types) {
				echo "<table class='odds'>\n";
				echo "<thead><tr><th>" . lang(193) . "</thead>\n";
				foreach ($user_types as $val) {
					echo "<tr><th><a href='" . h(ME) . "type=" . urlencode($val) . "'>" . h($val) . "</a>\n";
				}
				echo "</table>\n";
			}
			echo "<p class='links'><a href='" . h(ME) . "type='>" . lang(241) . "</a>\n";
		}

		if (support("event")) {
			echo "<h3 id='events'>" . lang(72) . "</h3>\n";
			$rows = get_rows("SHOW EVENTS");
			if ($rows) {
				echo "<table>\n";
				echo "<thead><tr><th>" . lang(193) . "<td>" . lang(300) . "<td>" . lang(221) . "<td>" . lang(222) . "<td></thead>\n";
				foreach ($rows as $row) {
					echo "<tr>";
					echo "<th>" . h($row["Name"]);
					echo "<td>" . ($row["Execute at"] ? lang(301) . "<td>" . $row["Execute at"] : lang(223) . " " . $row["Interval value"] . " " . $row["Interval field"] . "<td>$row[Starts]");
					echo "<td>$row[Ends]";
					echo '<td><a href="' . h(ME) . 'event=' . urlencode($row["Name"]) . '">' . lang(142) . '</a>';
				}
				echo "</table>\n";
				$event_scheduler = get_val("SELECT @@event_scheduler");
				if ($event_scheduler && $event_scheduler != "ON") {
					echo "<p class='error'><code class='jush-sqlset'>event_scheduler</code>: " . h($event_scheduler) . "\n";
				}
			}
			echo '<p class="links"><a href="' . h(ME) . 'event=">' . lang(220) . "</a>\n";
		}
	}
}

}

// each page calls its own page_header(), if the footer should not be called then the page exits
page_footer();
