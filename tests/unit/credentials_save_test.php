<?php
/*
 +-------------------------------------------------------------------------+
 | Copyright (C) 2004-2026 The Cacti Group                                 |
 +-------------------------------------------------------------------------+
 | Cacti: The Complete RRDtool-based Graphing Solution                     |
 +-------------------------------------------------------------------------+
*/

/*
 * The save action of both edit pages, run as Cacti runs it: the page is included
 * from a plugin directory and loads include/auth.php first.
 */

/**
 * @param string $page   The page to post to.
 * @param array  $stored The stored properties.
 * @param array  $post   The posted properties.
 *
 * @return array{props: ?array, enabled: ?string, messages: array}
 */
function credentials_test_save(string $page, string $type, array $stored, array $post): array {
	$root = sys_get_temp_dir() . '/credentials-save-' . bin2hex(random_bytes(6));

	mkdir($root . '/include', 0700, true);
	mkdir($root . '/plugins/page', 0700, true);
	symlink(dirname(__DIR__, 2), $root . '/plugins/credentials');
	file_put_contents($root . '/include/auth.php', '<?php include ' . var_export(realpath(__DIR__ . '/../fixtures/save-request.php'), true) . ';');

	$row     = array('id' => 5, 'name' => 'Store', 'type' => $type, 'user_id' => 1, 'provider_id' => 0, 'enabled' => 'on', 'properties' => json_encode($stored));
	$request = array(
		'row'  => $row,
		'post' => $post + array('action' => 'save', 'save_component_provider' => '1', 'save_component_credential' => '1', 'id' => '5', 'name' => 'Store', 'type' => $type, 'enabled' => 'on'),
	);

	$run     = '$GLOBALS["__save_request"] = json_decode($argv[2], true); $_SERVER["REQUEST_METHOD"] = "POST"; chdir("plugins/page"); include $argv[1];';
	$process = proc_open(array(PHP_BINARY, '-d', 'display_errors=stderr', '-r', $run, '--', '../credentials/' . $page, json_encode($request)), array(1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes, $root);
	$output  = (string) stream_get_contents($pipes[1]);
	$errors  = (string) stream_get_contents($pipes[2]);

	proc_close($process);

	unlink($root . '/include/auth.php');
	unlink($root . '/plugins/credentials');
	rmdir($root . '/plugins/page');
	rmdir($root . '/plugins');
	rmdir($root . '/include');
	rmdir($root);

	expect($errors)->toBe('');

	$result = json_decode($output, true);

	return array(
		'props'    => isset($result['saved']) ? json_decode($result['saved']['properties'], true) : null,
		'enabled'  => $result['saved']['enabled'] ?? null,
		'messages' => $result['messages'],
	);
}

$pages = array(
	'provider'   => array('credential_providers.php', 'vault', array('address' => 'https://one.example.com', 'tls_verify' => 'on', 'ca_bundle_path' => ''), 'address', 'Vault Address', 'token', 'Token'),
	'credential' => array('credentials.php', 'database', array('engine' => 'mysql', 'host' => 'one.example.com', 'port' => '3306', 'username' => 'cacti'), 'host', 'Host', 'password', 'Password'),
);

it('keeps the stored secret on a save that leaves the address alone', function (string $page, string $type, array $props, string $address, string $label, string $secret) {
	$result = credentials_test_save($page, $type, $props + array($secret => 'stored'), $props);

	expect($result['props'][$secret])->toBe('stored')
		->and($result['enabled'])->toBe('on')
		->and($result['messages'])->toHaveCount(1)
		->and($result['messages'][0][0])->toBe(MESSAGE_LEVEL_INFO);
})->with($pages);

it('refuses a new address without the secret and leaves the stored one alone', function (string $page, string $type, array $props, string $address, string $label, string $secret, string $secret_label) {
	$result = credentials_test_save($page, $type, $props + array($secret => 'stored'), array($address => 'two.example.com') + $props);

	expect($result['props'])->toBeNull()
		->and($result['messages'])->toHaveCount(1)
		->and($result['messages'][0][0])->toBe(MESSAGE_LEVEL_ERROR)
		->and($result['messages'][0][1])->toContain("'$label'")->toContain($secret_label)->toContain('Nothing was saved');
})->with($pages);

it('saves a new address with the secret entered for it', function (string $page, string $type, array $props, string $address, string $label, string $secret) {
	$result = credentials_test_save($page, $type, $props + array($secret => 'stored'), array($address => 'two.example.com', $secret => 'entered', $secret . '_confirm' => 'entered') + $props);

	expect($result['props'][$address])->toBe('two.example.com')
		->and($result['props'][$secret])->not->toBeIn(array('stored', 'entered', ''))
		->and($result['messages'])->toHaveCount(1)
		->and($result['messages'][0][0])->toBe(MESSAGE_LEVEL_INFO);
})->with($pages);

it('refuses verification that is turned off with any value the driver reads as off', function (string $value) {
	$props  = array('address' => 'https://one.example.com', 'tls_verify' => 'on');
	$result = credentials_test_save('credential_providers.php', 'vault', $props + array('token' => 'stored'), array('tls_verify' => $value) + $props);

	expect($result['props'])->toBeNull()
		->and($result['messages'][0][1])->toContain("'Verify TLS Certificate'")->toContain('Nothing was saved');
})->with(array('', '0', 'off', 'false'));

it('saves only a valid AWS region, or any region with an endpoint override', function (string $region, bool $valid, string $endpoint = '') {
	$result = credentials_test_save('credential_providers.php', 'aws', array('region' => 'us-east-1', 'secret_access_key' => 'stored'), array('region' => $region, 'endpoint' => $endpoint, 'secret_access_key' => 'entered'));

	expect($result['props'] !== null)->toBe($valid)
		->and($result['messages'])->toHaveCount(1)
		->and($result['messages'][0][0])->toBe($valid ? MESSAGE_LEVEL_INFO : MESSAGE_LEVEL_ERROR);
})->with(array(
	array('eu-central-1', true),
	array(' us-gov-west-1 ', true),
	array('us-iso-east-1', true),
	array('eusc-de-east-1', true),
	array('us-east-1/', false),
	array('us-east-1.example.com', false),
	array('example.com/us-east-1', false),
	array("us-east-1\nx", false),
	array('us', false),
	array('US-EAST-1', true),
	array('local', false),
	array('local', false, ' '),
	array('local', true, 'http://localhost:4566'),
	array('US-EAST-1', true, 'http://localhost:4566'),
));

it('keeps the stored secret of a provider with an endpoint override and any region', function (string $region) {
	$props  = array('region' => $region, 'endpoint' => 'http://localhost:4566', 'access_key_id' => 'id');
	$result = credentials_test_save('credential_providers.php', 'aws', $props + array('secret_access_key' => 'stored'), $props);

	expect($result['props']['secret_access_key'])->toBe('stored')
		->and($result['props']['region'])->toBe($region);
})->with(array('local', 'US-EAST-1'));

it('names the stored secrets it removed when only another one was entered', function () {
	$props  = array('address' => 'https://one.example.com', 'auth_method' => 'approle', 'role_id' => 'cacti', 'tls_verify' => 'on');
	$result = credentials_test_save('credential_providers.php', 'vault', $props + array('token' => 'stored', 'secret_id' => 'stored'), array('address' => 'https://two.example.com', 'secret_id' => 'entered') + $props);

	expect($result['props'])->not->toHaveKey('token')
		->and($result['messages'])->toHaveCount(1)
		->and($result['messages'][0][0])->toBe(2)
		->and($result['messages'][0][1])->toContain("'Vault Address'")->toContain('were removed: Token.');
});

it('saves a Managed Identity only with the address of a vault', function (string $auth_method, string $vault_url, bool $valid) {
	$stored = array('vault_url' => 'https://store.example.com', 'auth_method' => 'managed_identity');
	$result = credentials_test_save('credential_providers.php', 'azure', $stored, array('vault_url' => $vault_url, 'auth_method' => $auth_method));

	expect($result['props']['vault_url'] ?? null)->toBe($valid ? $vault_url : null)
		->and($result['messages'])->toHaveCount(1)
		->and($result['messages'][0][0])->toBe($valid ? MESSAGE_LEVEL_INFO : MESSAGE_LEVEL_ERROR)
		->and($result['messages'][0][1])->toContain($valid ? 'saved' : 'https://my-vault.vault.azure.net');
})->with(array(
	array('managed_identity', 'https://my-vault.vault.azure.net/', true),
	array('managed_identity', 'https://store.example.com', false),
	array('managed_identity', 'https://my-vault.vault.azure.net.example.com', false),
	array('client_secret', 'https://store.example.com', true),
));
