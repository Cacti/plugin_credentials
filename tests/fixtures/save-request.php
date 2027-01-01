<?php
/*
 +-------------------------------------------------------------------------+
 | Copyright (C) 2004-2026 The Cacti Group                                 |
 +-------------------------------------------------------------------------+
 | Cacti: The Complete RRDtool-based Graphing Solution                     |
 +-------------------------------------------------------------------------+
*/

/*
 * Stands in for include/auth.php when a test runs the save action of an edit
 * page in a process of its own. The request comes from
 * $GLOBALS['__save_request']: post, the posted fields, and row, the stored
 * record. What the page stored and the messages it raised are printed as JSON.
 */

require_once __DIR__ . '/../bootstrap-unit.php';

define('MESSAGE_LEVEL_WARN', 2);

credentials_test_mock_db('db_fetch_row_prepared', 'SELECT * FROM', $GLOBALS['__save_request']['row']);

function raise_message(string $id, string $text = '', int $level = 0): void {
	$GLOBALS['__save_request']['messages'][] = array($level, $text);
}

function set_default_action(string $default = ''): void {
}

function isset_request_var(string $name): bool {
	return isset($GLOBALS['__save_request']['post'][$name]);
}

function get_nfilter_request_var(string $name): mixed {
	return $GLOBALS['__save_request']['post'][$name] ?? '';
}

function get_request_var(string $name): mixed {
	return get_nfilter_request_var($name);
}

function get_filter_request_var(string $name): mixed {
	return get_nfilter_request_var($name);
}

function sql_save(array $row, string $table): int {
	$GLOBALS['__save_request']['saved'] = $row;

	return (int) $row['id'];
}

register_shutdown_function(function (): void {
	print json_encode(array_intersect_key($GLOBALS['__save_request'], array('saved' => 1, 'messages' => 1)));
});
