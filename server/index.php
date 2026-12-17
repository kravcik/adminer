<?php

if(!in_array($_SERVER['REMOTE_ADDR'], ['93.99.211.210', '46.23.61.118', '80.188.75.122', '185.7.20.242', '94.199.98.112']))
{
    exit('IP not allowed');
}

touch(__DIR__ . DIRECTORY_SEPARATOR . 'adminer.css');
require join(DIRECTORY_SEPARATOR, [__DIR__, '..', '..', 'vendor', 'dg', 'adminer-custom', 'index.php']);
