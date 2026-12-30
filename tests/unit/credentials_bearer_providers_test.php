<?php
/*
 +-------------------------------------------------------------------------+
 | Copyright (C) 2004-2026 The Cacti Group                                 |
 |                                                                         |
 | This program is free software; you can redistribute it and/or           |
 | modify it under the terms of the GNU General Public License             |
 | as published by the Free Software Foundation; either version 2          |
 | of the License, or (at your option) any later version.                  |
 +-------------------------------------------------------------------------+
 | Cacti: The Complete RRDtool-based Graphing Solution                     |
 +-------------------------------------------------------------------------+
 | http://www.cacti.net/                                                   |
 +-------------------------------------------------------------------------+
*/

/*
 * The Azure and Google Cloud drivers share their bearer-token probe and read steps in
 * AbstractProvider. These tests drive test() and resolve() of both with a stubbed HTTP
 * transport, so no request leaves the process.
 */

require_once __DIR__ . '/../../setup.php';
require_once __DIR__ . '/../../includes/providers.php';

class CredentialsBearerAzure extends AzureKeyVaultProvider {
	public array $requests  = array();
	public array $responses = array();

	protected function http(array $config, string $method, string $url, array $headers = array(), ?string $body = null): array {
		$this->requests[] = array('method' => $method, 'url' => $url, 'headers' => $headers);

		return array_shift($this->responses);
	}

	public function prepare(string $reference, callable $get_token): array {
		return $this->prepareResolve($reference, 'a name is required', $get_token);
	}
}

class CredentialsBearerGcp extends GcpSecretManagerProvider {
	public array $requests  = array();
	public array $responses = array();

	protected function http(array $config, string $method, string $url, array $headers = array(), ?string $body = null): array {
		$this->requests[] = array('method' => $method, 'url' => $url, 'headers' => $headers);

		return array_shift($this->responses);
	}
}

function credentials_bearer_azure_config(array $extra = array()): array {
	return $extra + array(
		'vault_url'     => 'https://v.vault.azure.net/',
		'auth_method'   => 'client_secret',
		'tenant_id'     => 'tenant',
		'client_id'     => 'client',
		'client_secret' => 'secret',
	);
}

function credentials_bearer_token(): array {
	return array(200, json_encode(array('access_token' => 'tok')), '');
}

describe('Azure Key Vault test()', function () {
	it('needs a vault URL and a token', function () {
		$azure = new CredentialsBearerAzure();

		expect($azure->test(array())[0])->toBeFalse();

		$azure->responses = array(array(401, '', ''));

		expect($azure->test(credentials_bearer_azure_config()))->toBe(array(false, 'Azure token request failed with HTTP 401.'));
	});

	it('reports success, an API error message, a bare status and a transport failure', function () {
		$azure            = new CredentialsBearerAzure();
		$azure->responses = array(
			credentials_bearer_token(), array(200, '{}', ''),
			credentials_bearer_token(), array(403, json_encode(array('error' => array('message' => 'Forbidden by policy'))), ''),
			credentials_bearer_token(), array(500, 'oops', ''),
			credentials_bearer_token(), array(null, '', 'connection refused'),
		);

		expect($azure->test(credentials_bearer_azure_config())[0])->toBeTrue()
			->and($azure->requests[1]['url'])->toBe('https://v.vault.azure.net/secrets?maxresults=1&api-version=7.4')
			->and($azure->requests[1]['headers'])->toContain('Authorization: Bearer tok')
			->and($azure->test(credentials_bearer_azure_config())[1])->toContain('Forbidden by policy')
			->and($azure->test(credentials_bearer_azure_config())[1])->toContain('HTTP 500')
			->and($azure->test(credentials_bearer_azure_config()))->toBe(array(false, 'connection refused'));
	});
});

describe('Azure Key Vault resolve()', function () {
	it('reads a secret, optionally a version and a JSON key', function () {
		$azure            = new CredentialsBearerAzure();
		$azure->responses = array(
			credentials_bearer_token(), array(200, json_encode(array('value' => 'plain')), ''),
			credentials_bearer_token(), array(200, json_encode(array('value' => json_encode(array('pw' => 'p1')))), ''),
		);

		expect($azure->resolve(credentials_bearer_azure_config(), 'my-secret'))->toBe(array(true, 'plain', ''))
			->and($azure->requests[1]['url'])->toBe('https://v.vault.azure.net/secrets/my-secret?api-version=7.4')
			->and($azure->resolve(credentials_bearer_azure_config(), 'my-secret/v1#pw'))->toBe(array(true, 'p1', ''))
			->and($azure->requests[3]['url'])->toBe('https://v.vault.azure.net/secrets/my-secret/v1?api-version=7.4');
	});

	it('uses the Managed Identity endpoint when asked to', function () {
		$azure            = new CredentialsBearerAzure();
		$azure->responses = array(credentials_bearer_token(), array(200, json_encode(array('value' => 'x')), ''));

		expect($azure->resolve(array('vault_url' => 'https://v.vault.azure.net', 'auth_method' => 'managed_identity', 'client_id' => 'mi'), 's')[0])->toBeTrue()
			->and($azure->requests[0]['url'])->toContain('169.254.169.254')->toContain('client_id=mi');
	});

	it('returns an error for each failure', function (array $responses, string $reference, string $message) {
		$azure            = new CredentialsBearerAzure();
		$azure->responses = $responses;

		[$ok, $value, $error] = $azure->resolve(credentials_bearer_azure_config(), $reference);

		expect($ok)->toBeFalse()
			->and($value)->toBeNull()
			->and($error)->toContain($message);
	})->with(array(
		'no name'            => array(array(), '', 'secret name is required'),
		'no token'           => array(array(array(500, '', '')), 's', 'token request failed'),
		'transport failure'  => array(array(credentials_bearer_token(), array(null, '', 'timed out')), 's', 'timed out'),
		'not found'          => array(array(credentials_bearer_token(), array(404, '', '')), 's', 'was not found'),
		'forbidden'          => array(array(credentials_bearer_token(), array(403, '', '')), 's', 'HTTP 403'),
		'not JSON'           => array(array(credentials_bearer_token(), array(200, 'not json', '')), 's', 'unexpected response'),
		'no value'           => array(array(credentials_bearer_token(), array(200, '{}', '')), 's', 'unexpected response'),
		'missing JSON key'   => array(array(credentials_bearer_token(), array(200, json_encode(array('value' => 'plain')), '')), 's#k', 'not a JSON object'),
	));
});

describe('Azure Key Vault with a Managed Identity', function () {
	it('sends the token to a vault of the public cloud', function (string $vault_url, string $requested) {
		$config = array('vault_url' => $vault_url, 'auth_method' => 'managed_identity');
		$azure  = new CredentialsBearerAzure();

		$azure->responses = array(
			credentials_bearer_token(), array(200, '{}', ''),
			credentials_bearer_token(), array(200, json_encode(array('value' => 'plain')), ''),
		);

		expect($azure->test($config)[0])->toBeTrue()
			->and($azure->resolve($config, 's'))->toBe(array(true, 'plain', ''))
			->and($azure->requests[0]['url'])->toContain('resource=' . rawurlencode('https://vault.azure.net'))
			->and($azure->requests[1]['url'])->toBe($requested . '/secrets?maxresults=1&api-version=7.4')
			->and($azure->requests[3]['url'])->toBe($requested . '/secrets/s?api-version=7.4')
			->and($azure->requests[3]['headers'])->toContain('Authorization: Bearer tok');
	})->with(array(
		'vault'            => array('https://my-vault.vault.azure.net', 'https://my-vault.vault.azure.net'),
		'trailing slashes' => array('https://my-vault.vault.azure.net//', 'https://my-vault.vault.azure.net'),
		'outer spaces'     => array(" https://my-vault.vault.azure.net\n", 'https://my-vault.vault.azure.net'),
		'capitals'         => array('HTTPS://My-Vault.VAULT.Azure.Net', 'HTTPS://My-Vault.VAULT.Azure.Net'),
		'default port'     => array('https://my-vault.vault.azure.net:443', 'https://my-vault.vault.azure.net:443'),
		'trailing dot'     => array('https://my-vault.vault.azure.net./', 'https://my-vault.vault.azure.net.'),
		'digits'           => array('https://0vault9.vault.azure.net', 'https://0vault9.vault.azure.net'),
	));

	it('asks for no token when the address is not such a vault', function (string $vault_url) {
		$config = array('vault_url' => $vault_url, 'auth_method' => 'managed_identity');
		$azure  = new CredentialsBearerAzure();

		$azure->responses = array_fill(0, 4, credentials_bearer_token());

		[$tested, $message]   = $azure->test($config);
		[$ok, $value, $error] = $azure->resolve($config, 's');

		expect($azure->requests)->toBe(array())
			->and($tested)->toBeFalse()
			->and($message)->toContain('Managed Identity')->toContain('Vault URL')
			->and($ok)->toBeFalse()
			->and($value)->toBeNull()
			->and($error)->toBe($message);
	})->with(array(
		'another host'             => array('https://store.example.com'),
		'http'                     => array(substr_replace('https://my-vault.vault.azure.net', 'http', 0, strlen('https'))),
		'no scheme'                => array('my-vault.vault.azure.net'),
		'another port'             => array('https://my-vault.vault.azure.net:8443'),
		'an empty port'            => array('https://my-vault.vault.azure.net:'),
		'no vault name'            => array('https://vault.azure.net'),
		'an empty vault name'      => array('https://.vault.azure.net'),
		'a hyphen first'           => array('https://-my.vault.azure.net'),
		'a hyphen last'            => array('https://my-.vault.azure.net'),
		'two labels'               => array('https://a.b.vault.azure.net'),
		'no dot before the suffix' => array('https://my-vaultvault.azure.net'),
		'a longer suffix'          => array('https://my-vault.vault.azure.net.example.com'),
		'another top level'        => array('https://my-vault.vault.azure.network'),
		'another character'        => array('https://my-vault.vault-azure.net'),
		'two trailing dots'        => array('https://my-vault.vault.azure.net..'),
		'user info'                => array('https://user@my-vault.vault.azure.net'),
		'a vault as user info'     => array('https://my-vault.vault.azure.net@store.example.com'),
		'a vault as user and port' => array('https://my-vault.vault.azure.net:443@store.example.com'),
		'a vault in the path'      => array('https://store.example.com/my-vault.vault.azure.net'),
		'a vault in the fragment'  => array('https://store.example.com#.vault.azure.net'),
		'a vault in the query'     => array('https://store.example.com?.vault.azure.net'),
		'a backslash'              => array('https://store.example.com\\.vault.azure.net'),
		'an encoded slash'         => array('https://store.example.com%2f.vault.azure.net'),
		'a line break'             => array("https://my-vault.vault.azure.net\n.example.com"),
		'a path'                   => array('https://my-vault.vault.azure.net/secrets'),
		'a query'                  => array('https://my-vault.vault.azure.net?x=1'),
		'a letter outside ASCII'   => array('https://my-vault.vault.a' . "\u{0437}" . 'ure.net'),
		'an IPv4 address'          => array('https://192.0.2.10'),
		'an IPv6 address'          => array('https://[2001:db8::10]'),
		'the private link zone'    => array('https://my-vault.privatelink.vaultcore.azure.net'),
		'a managed HSM'            => array('https://my-hsm.managedhsm.azure.net'),
		'the US Government cloud'  => array('https://my-vault.vault.usgovcloudapi.net'),
		'the 21Vianet cloud'       => array('https://my-vault.vault.azure.cn'),
	));

	it('leaves the address of a service principal alone', function () {
		$azure            = new CredentialsBearerAzure();
		$azure->responses = array(credentials_bearer_token(), array(200, json_encode(array('value' => 'plain')), ''));

		expect($azure->resolve(credentials_bearer_azure_config(array('vault_url' => 'https://vault.example.com')), 's'))->toBe(array(true, 'plain', ''))
			->and($azure->requests[1]['url'])->toBe('https://vault.example.com/secrets/s?api-version=7.4');
	});
});

describe('prepareResolve()', function () {
	it('returns a null token and the message when the reference or the token is missing', function () {
		$azure = new CredentialsBearerAzure();

		expect($azure->prepare(' #key', fn () => array('t', '')))->toBe(array('', 'key', null, 'a name is required'))
			->and($azure->prepare('name#key', fn () => array(null, 'no token')))->toBe(array('name', 'key', null, 'no token'))
			->and($azure->prepare('name', fn () => array('t', '')))->toBe(array('name', null, 't', null));
	});
});

describe('Google Cloud Secret Manager', function () {
	it('probes with an instance token and reports a missing token', function () {
		$gcp            = new CredentialsBearerGcp();
		$gcp->responses = array(credentials_bearer_token(), array(200, '{}', ''));

		expect($gcp->test(array('project_id' => 'p', 'use_instance_sa' => 'on')))->toBe(array(true, 'Successfully authenticated to Google Cloud Secret Manager.'))
			->and($gcp->requests[1]['url'])->toBe('https://secretmanager.googleapis.com/v1/projects/p/secrets?pageSize=1')
			->and($gcp->test(array('project_id' => 'p'))[0])->toBeFalse()
			->and($gcp->test(array())[0])->toBeFalse();
	});

	it('reads a base64 payload and rejects the unusable answers', function (array $responses, bool $ok, string $expected) {
		$gcp            = new CredentialsBearerGcp();
		$gcp->responses = $responses;

		[$result, $value, $error] = $gcp->resolve(array('project_id' => 'p', 'use_instance_sa' => 'on'), 'name/3#k');

		expect($result)->toBe($ok)
			->and($ok ? $value : $error)->toContain($expected);
	})->with(array(
		'value'      => array(array(credentials_bearer_token(), array(200, json_encode(array('payload' => array('data' => base64_encode(json_encode(array('k' => 'v')))))), '')), true, 'v'),
		'bad base64' => array(array(credentials_bearer_token(), array(200, json_encode(array('payload' => array('data' => '***'))), '')), false, 'could not be decoded'),
		'no payload' => array(array(credentials_bearer_token(), array(200, '{}', '')), false, 'unexpected response'),
		'not found'  => array(array(credentials_bearer_token(), array(404, '', '')), false, 'was not found'),
		'error'      => array(array(credentials_bearer_token(), array(null, '', 'refused')), false, 'refused'),
	));
});

it('names only the HTTP status when a driver does not override bearerError()', function () {
	$method = new ReflectionMethod(VaultProvider::class, 'bearerError');

	expect($method->invoke(new VaultProvider(), 503, 'body'))->toBe('HTTP 503');
});
