<?php
// ruleid: crypto-function-named-algorithm
$h = md5($data); // message: md5
// ruleid: crypto-function-named-algorithm
$p = password_hash($pw, PASSWORD_BCRYPT, ["cost" => 12]); // message: password_hash
