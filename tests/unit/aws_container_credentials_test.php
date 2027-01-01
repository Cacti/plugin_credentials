<?php
/*
 +-------------------------------------------------------------------------+
 | Copyright (C) 2004-2026 The Cacti Group                                 |
 +-------------------------------------------------------------------------+
 | Cacti: The Complete RRDtool-based Graphing Solution                     |
 +-------------------------------------------------------------------------+
 | http://www.cacti.net/                                                   |
 +-------------------------------------------------------------------------+
*/

/*
 * Regression coverage for the AWS ECS/EKS container credentials endpoint
 * allowlist. The full-URI source may only be an HTTPS endpoint or plain HTTP to
 * a genuine loopback/link-local address, so a crafted host cannot capture the
 * container authorization token. Exercised through reflection as the method is
 * an internal guard.
 */

beforeAll(function () {
	require_once __DIR__ . '/../../setup.php';
});

function credentials_test_aws_allowed_uri(string $uri): bool {
	$method = new ReflectionMethod(AwsSecretsManagerProvider::class, 'allowedContainerUri');

	return (bool) $method->invoke(new AwsSecretsManagerProvider(), $uri);
}

/**
 * An AWS driver that records its requests instead of sending them.
 *
 * @return AwsSecretsManagerProvider
 */
function credentials_test_aws_driver(): AwsSecretsManagerProvider {
	return new class extends AwsSecretsManagerProvider {
		public array $urls = array();

		public array $scopes = array();

		protected function http(array $config, string $method, string $url, array $headers = array(), ?string $body = null): array {
			$this->urls[]   = $url;
			$this->scopes[] = preg_match('~Credential=[^/]+/\d+/([^/]+)/~', implode("\n", $headers), $match) ? $match[1] : '';

			return array(200, '{}', '');
		}
	};
}

it('uses any region name with an endpoint override', function (string $region) {
	$driver = credentials_test_aws_driver();
	$config = array('access_key_id' => 'id', 'secret_access_key' => 'key', 'region' => $region, 'endpoint' => 'http://localhost:4566');

	expect($driver->test($config)[0])->toBeTrue()
		->and($driver->resolve($config, 'name')[2])->not->toContain('is not valid')
		->and($driver->urls)->toBe(array('http://localhost:4566/', 'http://localhost:4566/'))
		->and($driver->scopes)->toBe(array($region, $region));
})->with(array('local', 'US-EAST-1', 'us-east-1'));

it('reads a region without an endpoint override in lower case', function (string $endpoint) {
	$driver = credentials_test_aws_driver();

	expect($driver->test(array('access_key_id' => 'id', 'secret_access_key' => 'key', 'region' => 'CN-North-1', 'endpoint' => $endpoint))[0])->toBeTrue()
		->and($driver->urls)->toBe(array('https://secretsmanager.cn-north-1.amazonaws.com.cn/'))
		->and($driver->scopes)->toBe(array('cn-north-1'));
})->with(array('', ' '));

it('sends no request for a region that is not a region name', function () {
	$driver = credentials_test_aws_driver();
	$config = array('access_key_id' => 'id', 'secret_access_key' => 'key');

	expect($driver->test($config + array('region' => 'us-east-1/'))[0])->toBeFalse()
		->and($driver->urls)->toBe(array())
		->and($driver->test($config + array('region' => ' cn-north-1 '))[0])->toBeTrue()
		->and($driver->urls)->toBe(array('https://secretsmanager.cn-north-1.amazonaws.com.cn/'));
});

it('accepts HTTPS and genuine loopback or link-local container endpoints', function () {
	expect(credentials_test_aws_allowed_uri('https://example.com/creds'))->toBeTrue()
		->and(credentials_test_aws_allowed_uri('http://127.0.0.1/creds'))->toBeTrue()
		->and(credentials_test_aws_allowed_uri('http://127.0.0.53/creds'))->toBeTrue()
		->and(credentials_test_aws_allowed_uri('http://localhost/creds'))->toBeTrue()
		->and(credentials_test_aws_allowed_uri('http://[::1]/creds'))->toBeTrue()
		->and(credentials_test_aws_allowed_uri('http://169.254.170.2/v2/credentials'))->toBeTrue()
		->and(credentials_test_aws_allowed_uri('http://[fd00:ec2::23]/credentials'))->toBeTrue();
});

it('rejects public hosts, 127-prefixed DNS names and non-http schemes', function () {
	expect(credentials_test_aws_allowed_uri('http://127.attacker.example/creds'))->toBeFalse()
		->and(credentials_test_aws_allowed_uri('http://evil.example/creds'))->toBeFalse()
		->and(credentials_test_aws_allowed_uri('http://169.254.169.254/creds'))->toBeFalse()
		->and(credentials_test_aws_allowed_uri('ftp://127.0.0.1/creds'))->toBeFalse()
		->and(credentials_test_aws_allowed_uri('not a url'))->toBeFalse();
});

it('rejects a userinfo trick that would exfiltrate the token off the link-local host', function () {
	// an AWS_CONTAINER_CREDENTIALS_RELATIVE_URI of '@attacker.example/credentials'
	// assembles to this URL; parse_url makes attacker.example the host
	expect(credentials_test_aws_allowed_uri('http://169.254.170.2@attacker.example/credentials'))->toBeFalse()
		->and(credentials_test_aws_allowed_uri('http://127.0.0.1@evil.example/x'))->toBeFalse();
});
