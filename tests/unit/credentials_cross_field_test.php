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

it('reuses stored secrets only while the destination is the same', function (string $type, string $address, string $secret) {
	$fields = credentials_provider_driver($type)?->configFields() ?? credentials_types()[$type]['fields'];
	$stored = array($address => 'https://store.example.com', $secret => 'enc', 'timeout' => '15', 'tls_verify' => 'on');
	$reuse  = fn (array $posted): array => credentials_reusable_secrets($fields, $stored, fn (string $name): string => $posted[$name] ?? ($name === 'tls_verify' ? 'on' : ''));

	/* the drivers send all of these to the same place */
	foreach (array('https://store.example.com', 'https://store.example.com/', 'https://STORE.example.com', 'HTTPS://store.example.com', ' https://store.example.com ') as $same) {
		expect($reuse(array($address => $same, 'timeout' => '30')))->toBe(array($stored, '', ''));
	}

	foreach (array('https://store.example.com:8200', 'http://store.example.com', 'https://store.example.com/Path', 'https://store.example.com@other.example.com', '') as $changed) {
		[$props, $refused, $removed] = $reuse(array($address => $changed));

		expect($props)->toBe(array())
			->and($refused)->toContain($fields[$address]['friendly_name'])->toContain($fields[$secret]['friendly_name'])
			->and($removed)->toBe('');
	}

	/* nothing is missing when the secret is entered along with the new address */
	expect($reuse(array($address => 'https://other.example.com', $secret => 'new')))->toBe(array(array(), '', ''));
})->with(array(
	'vault'         => array('vault', 'address', 'token'),
	'openbao'       => array('openbao', 'address', 'secret_id'),
	'aws'           => array('aws', 'endpoint', 'secret_access_key'),
	'azure'         => array('azure', 'vault_url', 'client_secret'),
	'conjur'        => array('conjur', 'appliance_url', 'api_key'),
	'oauth2'        => array('oauth2_client', 'token_url', 'client_secret'),
	'database'      => array('database', 'host', 'password'),
	'database port' => array('database', 'port', 'password'),
	'vmware'        => array('vmware', 'server', 'password'),
));

it('names the stored secrets that are removed when only another one is entered', function () {
	$fields = credentials_provider_driver('aws')->configFields();
	$stored = array('region' => 'us-east-1', 'secret_access_key' => 'enc', 'session_token' => 'enc');
	$posted = array('region' => 'eu-west-1', 'secret_access_key' => 'new');

	[$props, $refused, $removed] = credentials_reusable_secrets($fields, $stored, fn (string $name): string => $posted[$name] ?? '');

	expect($props)->toBe(array())
		->and($refused)->toBe('')
		->and($removed)->toContain("'" . $fields['region']['friendly_name'] . "'")->toContain($fields['session_token']['friendly_name'] . '.')
		->and($removed)->not->toContain($fields['secret_access_key']['friendly_name']);
});

it('compares the parts of an address the way they are used', function (string $old, string $new, bool $same) {
	$fields = credentials_provider_driver('vault')->configFields();
	$stored = array('address' => $old, 'token' => 'enc');

	expect(credentials_reusable_secrets($fields, $stored, fn (string $name): string => array('address' => $new, 'tls_verify' => 'on')[$name] ?? '')[0])->toBe($same ? $stored : array());
})->with(array(
	'case of the path'     => array('https://store.example.com/One', 'https://store.example.com/one', false),
	'host before a path'   => array('https://Store.example.com/One/', 'https://store.example.com/One', true),
	'host without scheme'  => array('Store.example.com:8200', 'store.example.com:8200', true),
	'case of the user'     => array('https://Me@store.example.com', 'https://me@store.example.com', false),
));

it('asks for the secrets again when the server is verified less strictly or against another CA', function (array $old, array $new, string $changed) {
	$fields = credentials_provider_driver('vault')->configFields();
	$stored = array('address' => 'https://store.example.com', 'token' => 'enc') + $old;
	$posted = array('address' => 'https://store.example.com') + $new;

	[$props, $refused] = credentials_reusable_secrets($fields, $stored, fn (string $name): string => $posted[$name] ?? '');

	expect($props)->toBe($changed === '' ? $stored : array())
		->and($refused === '' ? '' : explode("'", $refused)[1])->toBe($changed);
})->with(array(
	'verification turned off'          => array(array('tls_verify' => 'on'), array('tls_verify' => ''), 'Verify TLS Certificate'),
	'turned off, never stored before'  => array(array(), array('tls_verify' => ''), 'Verify TLS Certificate'),
	'verification turned on'           => array(array('tls_verify' => ''), array('tls_verify' => 'on'), ''),
	'turned off with another value'    => array(array('tls_verify' => 'on'), array('tls_verify' => '0'), 'Verify TLS Certificate'),
	'turned off in capitals'           => array(array('tls_verify' => '1'), array('tls_verify' => 'ON'), 'Verify TLS Certificate'),
	'on, written differently'          => array(array('tls_verify' => 'on'), array('tls_verify' => '1'), ''),
	'off, written differently'         => array(array('tls_verify' => 'no'), array('tls_verify' => ''), ''),
	'verification stays off'           => array(array('tls_verify' => ''), array('tls_verify' => ''), ''),
	'another CA'                       => array(array('tls_verify' => 'on', 'ca_bundle_path' => '/etc/ca/one.pem'), array('tls_verify' => 'on', 'ca_bundle_path' => '/etc/ca/two.pem'), 'CA Bundle Path'),
	'another case in the CA path'      => array(array('tls_verify' => 'on', 'ca_bundle_path' => '/etc/ca/one.pem'), array('tls_verify' => 'on', 'ca_bundle_path' => '/etc/ca/One.pem'), 'CA Bundle Path'),
	'spaces around the CA path'        => array(array('tls_verify' => 'on', 'ca_bundle_path' => '/etc/ca/one.pem'), array('tls_verify' => 'on', 'ca_bundle_path' => ' /etc/ca/one.pem '), ''),
	'CA removed'                       => array(array('tls_verify' => 'on', 'ca_bundle_path' => '/etc/ca/one.pem'), array('tls_verify' => 'on', 'ca_bundle_path' => ''), 'CA Bundle Path'),
));

it('compares the host the AWS driver connects to', function (array $old, array $new, string $changed) {
	$stored = array('secret_access_key' => 'enc') + $old;

	[$props, $refused] = credentials_reusable_secrets(credentials_provider_driver('aws')->configFields(), $stored, fn (string $name): string => $new[$name] ?? '');

	expect($props)->toBe($changed === '' ? $stored : array())
		->and($refused === '' ? '' : explode("'", $refused)[1])->toBe($changed);
})->with(array(
	'same region with spaces'      => array(array('region' => 'us-east-1'), array('region' => ' us-east-1 '), ''),
	'same region in capitals'      => array(array('region' => 'US-EAST-1'), array('region' => 'us-east-1'), ''),
	'another region'               => array(array('region' => 'us-east-1'), array('region' => 'eu-west-1'), 'Region'),
	'region with a slash'          => array(array('region' => 'us-east-1'), array('region' => 'us-east-1/'), 'Region'),
	'slash removed'                => array(array('region' => 'us-east-1/'), array('region' => 'us-east-1'), 'Region'),
	'region behind an endpoint'    => array(array('region' => 'us-east-1', 'endpoint' => 'https://vpce.example.com'), array('region' => 'eu-west-1', 'endpoint' => 'https://VPCE.example.com/'), ''),
	'another endpoint'             => array(array('region' => 'us-east-1', 'endpoint' => 'https://one.example.com'), array('region' => 'us-east-1', 'endpoint' => 'https://two.example.com'), 'Endpoint Override'),
	'endpoint removed'             => array(array('region' => 'us-east-1', 'endpoint' => 'https://one.example.com'), array('region' => 'us-east-1'), 'Endpoint Override'),
	'endpoint that is the default' => array(array('region' => 'us-east-1'), array('region' => 'us-east-1', 'endpoint' => 'https://secretsmanager.us-east-1.amazonaws.com'), ''),
));

it('has no secrets to ask for on a new entry or a type without an address', function () {
	$fields = credentials_provider_driver('vault')->configFields();

	expect(credentials_reusable_secrets($fields, array(), fn (string $name): string => 'x'))->toBe(array(array(), '', ''))
		->and(credentials_reusable_secrets(credentials_provider_driver('gcp')->configFields(), array('service_account_json' => 'enc'), fn (string $name): string => ''))
		->toBe(array(array('service_account_json' => 'enc'), '', ''));
});
