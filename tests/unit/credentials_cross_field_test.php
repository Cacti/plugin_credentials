<?php
/*
 +-------------------------------------------------------------------------+
 | Copyright (C) 2004-2026 The Cacti Group                                 |
 +-------------------------------------------------------------------------+
 | Cacti: The Complete RRDtool-based Graphing Solution                     |
 +-------------------------------------------------------------------------+
*/

/*
 * Unit coverage for the cross-field validator and the fail-safe encryptor in
 * includes/functions.php.
 */

beforeAll(function () {
	require_once __DIR__ . '/../../setup.php';
});

beforeEach(function () {
	credentials_test_reset_key();
});

it('requires the SSH secret matching the chosen auth method', function () {
	expect(credentials_cross_field_error('ssh', array('auth_method' => 'password')))
		->toContain('password is required')
		->and(credentials_cross_field_error('ssh', array('auth_method' => 'key')))
		->toContain('private key is required')
		->and(credentials_cross_field_error('ssh', array('auth_method' => 'password', 'password' => 'enc')))
		->toBe('')
		->and(credentials_cross_field_error('ssh', array('auth_method' => 'key', 'private_key' => 'enc')))
		->toBe('');
});

it('rejects the SNMP v3 noAuthPriv combination', function () {
	expect(credentials_cross_field_error('snmpv3', array('auth_protocol' => 'none', 'priv_protocol' => 'AES-128')))
		->toContain('noAuthPriv');
});

it('requires SNMP v3 passphrases for each selected protocol', function () {
	expect(credentials_cross_field_error('snmpv3', array('auth_protocol' => 'SHA')))
		->toContain('authentication passphrase is required')
		->and(credentials_cross_field_error('snmpv3', array('auth_protocol' => 'SHA', 'auth_passphrase' => 'enc', 'priv_protocol' => 'AES-128')))
		->toContain('privacy passphrase is required');
});

it('accepts a fully specified SNMP v3 credential and unrelated types', function () {
	expect(credentials_cross_field_error('snmpv3', array(
		'auth_protocol'   => 'SHA',
		'auth_passphrase' => 'enc',
		'priv_protocol'   => 'AES-128',
		'priv_passphrase' => 'enc',
	)))->toBe('')
		->and(credentials_cross_field_error('userpass', array()))->toBe('');
});

it('returns a success pair when encryption works', function () {
	list($ok, $value) = credentials_try_encrypt('secret');

	expect($ok)->toBeTrue()
		->and($value)->not->toBe('')
		->and($value)->not->toBe('secret');
});

it('returns a failure pair instead of throwing when encryption fails', function () {
	$restore = $GLOBALS['__test_settings']['secret_encryption_key'];
	// a corrupt key makes cacti_secret_key() throw; credentials_try_encrypt must catch it
	$GLOBALS['__test_settings']['secret_encryption_key'] = 'not-a-valid-32-byte-key';

	try {
		list($ok, $value) = credentials_try_encrypt('secret');

		expect($ok)->toBeFalse()
			->and($value)->toBe('');
	} finally {
		$GLOBALS['__test_settings']['secret_encryption_key'] = $restore;
	}
});

it('reuses stored secrets only while the address is exactly the same', function (string $type, string $address, string $secret) {
	$fields = credentials_provider_driver($type)?->configFields() ?? credentials_types()[$type]['fields'];
	$stored = array($address => 'https://store.example.com', $secret => 'enc', 'timeout' => '15');
	$reuse  = fn (array $posted): array => credentials_reusable_secrets($fields, $stored, fn (string $name): string => $posted[$name] ?? '');

	expect($reuse(array($address => 'https://store.example.com', 'timeout' => '30')))->toBe(array($stored, ''));

	foreach (array('https://store.example.com/', 'https://store.example.com:8200', 'http://store.example.com', 'https://STORE.example.com', ' https://store.example.com', '') as $changed) {
		[$props, $message] = $reuse(array($address => $changed));

		expect($props)->toBe(array())
			->and($message)->toContain($fields[$address]['friendly_name'])->toContain($fields[$secret]['friendly_name'])
			->and($message)->not->toContain('enc,');
	}

	/* nothing is missing when the secret is entered along with the new address */
	expect($reuse(array($address => 'https://other.example.com', $secret => 'new')))->toBe(array(array(), ''));
})->with(array(
	'vault'         => array('vault', 'address', 'token'),
	'openbao'       => array('openbao', 'address', 'secret_id'),
	'aws'           => array('aws', 'endpoint', 'secret_access_key'),
	'aws region'    => array('aws', 'region', 'secret_access_key'),
	'azure'         => array('azure', 'vault_url', 'client_secret'),
	'conjur'        => array('conjur', 'appliance_url', 'api_key'),
	'oauth2'        => array('oauth2_client', 'token_url', 'client_secret'),
	'database'      => array('database', 'host', 'password'),
	'database port' => array('database', 'port', 'password'),
	'vmware'        => array('vmware', 'server', 'password'),
));

it('has no secrets to ask for on a new entry or a type without an address', function () {
	$fields = credentials_provider_driver('vault')->configFields();

	expect(credentials_reusable_secrets($fields, array(), fn (string $name): string => 'x'))->toBe(array(array(), ''))
		->and(credentials_reusable_secrets(credentials_provider_driver('gcp')->configFields(), array('service_account_json' => 'enc'), fn (string $name): string => ''))
		->toBe(array(array('service_account_json' => 'enc'), ''));
});
