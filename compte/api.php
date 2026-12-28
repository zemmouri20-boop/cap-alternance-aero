<?php
// Compte apprenant de Cap Alternance Aéro. Le serveur ne reçoit ni pseudo en clair, ni mot de passe, ni dossier lisible :
// le navigateur chiffre tout avant l'envoi (voir « Mon compte » dans index.html).
declare(strict_types=1);
ini_set('display_errors','0');
const TAILLE_MAX=4200000, SESSION_LONGUE=2592000, SESSION_COURTE=10800, INACTIF=63072000;
function rend(int $code,array $o): never {http_response_code($code);header('Content-Type: application/json; charset=utf-8');header('Cache-Control: no-store');header('X-Content-Type-Options: nosniff');echo json_encode($o);exit;}
set_exception_handler(function($e){error_log('compte: '.$e->getMessage());rend(500,['erreur'=>'service']);});
if(($_SERVER['REQUEST_METHOD']??'')!=='POST')rend(405,['erreur'=>'methode']);
if(!str_starts_with($_SERVER['CONTENT_TYPE']??'','application/json'))rend(415,['erreur'=>'format']);
$or=$_SERVER['HTTP_ORIGIN']??'';
if($or===''||preg_replace('~^https?://~','',$or)!==($_SERVER['HTTP_HOST']??''))rend(403,['erreur'=>'origine']);
$brut=file_get_contents('php://input',false,null,0,TAILLE_MAX+10000);
if(strlen($brut)>TAILLE_MAX+5000)rend(413,['erreur'=>'taille']);
$q=json_decode($brut,true);if(!is_array($q))rend(400,['erreur'=>'format']);

// Réglages hors du dossier publié : dsn, user, pass, secret (au moins 32 caractères au hasard)
$c=require (getenv('CAP_CONFIG')?:dirname(__DIR__,2).'/cap-compte-config.php');
if(strlen($c['secret']??'')<32)throw new RuntimeException('secret absent');
$db=new PDO($c['dsn'],$c['user']??null,$c['pass']??null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_EMULATE_PREPARES=>false]);
$t=time();
function sql(string $s,array $p=[]): PDOStatement {global $db;$r=$db->prepare($s);$r->execute($p);return $r;}
function champ(string $k,string $re): string {global $q;$v=$q[$k]??null;if(!is_string($v)||!preg_match($re,$v))rend(400,['erreur'=>'format']);return $v;}
const HEX='/^[0-9a-f]{64}$/D', BOITE='~^[A-Za-z0-9+/]{16}\.[A-Za-z0-9+/]+={0,2}$~D';
function boite(string $k,int $max): string {global $q;if(!is_string($q[$k]??null))rend(400,['erreur'=>'format']);if(strlen($q[$k])>$max)rend(413,['erreur'=>'taille']);return champ($k,BOITE);}
$ip=hash_hmac('sha256',$_SERVER['REMOTE_ADDR']??'',$c['secret']);
// Compteur par clé et par fenêtre : une salle entière partage la même adresse IP, d'où des plafonds larges par IP
function trop(string $cle,int $max): bool {global $t;sql('DELETE FROM essais WHERE fin<?',[$t]);
  return (int)sql('SELECT COUNT(*) FROM essais WHERE cle=?',[$cle])->fetchColumn()>=$max;}
function note(string $cle,int $duree): void {global $t;sql('INSERT INTO essais(cle,fin) VALUES(?,?)',[$cle,$t+$duree]);}
function session(string $id): string {global $q,$t;$j=bin2hex(random_bytes(32));sql('DELETE FROM sessions WHERE fin<?',[$t]);
  sql('INSERT INTO sessions(jeton,compte,fin) VALUES(?,?,?)',[hash('sha256',$j),$id,$t+(($q['long']??false)===true?SESSION_LONGUE:SESSION_COURTE)]);return $j;}
function compteDe(): array {global $t;$j=hash('sha256',champ('jeton',HEX));
  $l=sql('SELECT c.*,s.fin AS s_fin FROM sessions s JOIN comptes c ON c.id=s.compte WHERE s.jeton=? AND s.fin>=?',[$j,$t])->fetch();
  if(!$l)rend(401,['erreur'=>'session']);return $l;}
function prouve(string $id,string $col): array {global $ip;$p=champ('preuve',HEX);$k='c:'.$id;
  if(trop($k,10)||trop('i:'.$ip,300))rend(429,['erreur'=>'attente']);
  $l=sql('SELECT * FROM comptes WHERE id=?',[$id])->fetch();
  $ok=password_verify($p,$l?$l[$col]:'$2y$10$V9M899OYSnLoJBjqU0hSL.ZajYsT11BdTlTEtMqxYcsZoFgKhoqTC');
  if(!$l||!$ok){note($k,900);note('i:'.$ip,900);rend(403,['erreur'=>'acces']);}
  sql('DELETE FROM essais WHERE cle=?',[$k]);return $l;}
$H=fn(string $p)=>password_hash($p,PASSWORD_BCRYPT);

switch($q['action']??''){
case 'creer':
  $id=champ('id',HEX);if(trop('n:'.$ip,60))rend(429,['erreur'=>'attente']);
  $v=[$id,$H(champ('preuve',HEX)),boite('cle',200),$H(champ('preuve_s',HEX)),boite('cle_s',200),boite('dossier',TAILLE_MAX),1,$t,$t];
  if(sql('SELECT 1 FROM comptes WHERE id=?',[$id])->fetch())rend(409,['erreur'=>'pris']);
  note('n:'.$ip,3600);
  try{sql('INSERT INTO comptes(id,preuve,cle,preuve_s,cle_s,dossier,version,cree,vu) VALUES(?,?,?,?,?,?,?,?,?)',$v);}
  catch(PDOException $e){if(str_starts_with((string)$e->getCode(),'23'))rend(409,['erreur'=>'pris']);throw $e;}
  // Ménage : comptes sans connexion depuis deux ans
  sql('DELETE FROM sessions WHERE compte IN (SELECT id FROM comptes WHERE vu<?)',[$t-INACTIF]);sql('DELETE FROM comptes WHERE vu<?',[$t-INACTIF]);
  rend(200,['jeton'=>session($id),'version'=>1]);
case 'ouvrir':
  $l=prouve(champ('id',HEX),'preuve');sql('UPDATE comptes SET vu=? WHERE id=?',[$t,$l['id']]);
  rend(200,['jeton'=>session($l['id']),'cle'=>$l['cle'],'version'=>(int)$l['version'],'dossier'=>$l['dossier']]);
case 'secours':
  $l=prouve(champ('id',HEX),'preuve_s');sql('UPDATE comptes SET vu=? WHERE id=?',[$t,$l['id']]);
  rend(200,['jeton'=>session($l['id']),'cle_s'=>$l['cle_s'],'version'=>(int)$l['version'],'dossier'=>$l['dossier']]);
case 'lire':
  $l=compteDe();sql('UPDATE comptes SET vu=? WHERE id=?',[$t,$l['id']]);$v=(int)$l['version'];
  rend(200,['version'=>$v]+($v!==($q['version']??0)?['dossier'=>$l['dossier']]:[]));
case 'garder':
  $l=compteDe();$v=$q['version']??null;if(!is_int($v))rend(400,['erreur'=>'format']);
  // La version connue de l'appareil doit être la dernière : un vieil appareil n'écrase jamais un travail plus récent
  $n=sql('UPDATE comptes SET dossier=?,version=version+1,vu=? WHERE id=? AND version=?',[boite('dossier',TAILLE_MAX),$t,$l['id'],$v])->rowCount();
  if(!$n)rend(409,['erreur'=>'version']);
  rend(200,['version'=>$v+1]);
case 'changer':
  // Preuve exigée en plus de la session : mot de passe actuel, ou code de secours
  $s=compteDe();$l=prouve($s['id'],($q['par']??'')==='secours'?'preuve_s':'preuve');
  sql('UPDATE comptes SET preuve=?,cle=?,preuve_s=?,cle_s=? WHERE id=?',[$H(champ('n_preuve',HEX)),boite('cle',200),$H(champ('n_preuve_s',HEX)),boite('cle_s',200),$l['id']]);
  sql('DELETE FROM sessions WHERE compte=?',[$l['id']]);
  rend(200,['jeton'=>session($l['id'])]);
case 'supprimer':
  $s=compteDe();$l=prouve($s['id'],'preuve');
  sql('DELETE FROM sessions WHERE compte=?',[$l['id']]);sql('DELETE FROM comptes WHERE id=?',[$l['id']]);rend(200,['ok'=>true]);
case 'fermer':
  sql('DELETE FROM sessions WHERE jeton=?',[hash('sha256',champ('jeton',HEX))]);rend(200,['ok'=>true]);
default:rend(400,['erreur'=>'action']);
}
