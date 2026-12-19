<?php
/*
 +-------------------------------------------------------------------------+
 | Copyright (C) 2004-2026 The Cacti Group                                 |
 |                                                                         |
 | This program is free software; you can redistribute it and/or          |
 | modify it under the terms of the GNU General Public License             |
 | as published by the Free Software Foundation; either version 2          |
 | of the License, or (at your option) any later version.                  |
 +-------------------------------------------------------------------------+
 | Cacti: The Complete RRDTool-based Graphing Solution                     |
 +-------------------------------------------------------------------------+
 | http://www.cacti.net/                                                   |
 +-------------------------------------------------------------------------+
*/

beforeAll(function () {
	require_once __DIR__ . '/../../setup.php';
});

beforeEach(function () {
	$GLOBALS['__test_validated_input_numbers'] = array();
});

it('returns validated IDs from checked rows only', function () {
	$post = array(
		'chk_4'         => 'on',
		'chk_27'        => 'on',
		'chk_not-a-row' => 'on',
		'other_field'   => 'on',
	);

	expect(credentials_selected_post_ids($post))->toBe(array(4, 27))
		->and($GLOBALS['__test_validated_input_numbers'])->toBe(array(
			array('4', 'chk_id'),
			array('27', 'chk_id'),
		));
});
