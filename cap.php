<?php
// captcha.php
session_start();

$width = 140; $height = 40;
$image = imagecreatetruecolor($width, $height);

// Colors
$bg = imagecolorallocate($image, 240, 248, 255);
$black = imagecolorallocate($image, 33, 37, 41);

// Fill background
imagefilledrectangle($image, 0, 0, $width, $height, $bg);

// Random text
$chars = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; // avoid ambiguous chars
$len = 5;
$captcha = '';
for ($i=0;$i<$len;$i++) $captcha .= $chars[random_int(0, strlen($chars)-1)];

$_SESSION['captcha_text'] = $captcha;

// Add noise lines
for ($i=0;$i<5;$i++){
    $col = imagecolorallocate($image, random_int(100,200), random_int(100,200), random_int(100,200));
    imageline($image, random_int(0,$width), random_int(0,$height), random_int(0,$width), random_int(0,$height), $col);
}

// Draw text with slight rotation
$fontSize = 18;
$fontFile = __DIR__ . '/fonts/arial.ttf'; // optional: add an actual TTF font file in fonts/
$x = 10;
for ($i = 0; $i < strlen($captcha); $i++) {
    $angle = random_int(-18,18);
    $y = random_int(24, 30);
    $char = $captcha[$i];
    if (file_exists($fontFile)) {
        imagettftext($image, $fontSize, $angle, $x, $y, $black, $fontFile, $char);
    } else {
        // fallback: built-in font
        imagestring($image, 5, $x, 10, $char, $black);
    }
    $x += 22;
}

// Output image
header('Content-Type: image/png');
imagepng($image);
imagedestroy($image);
