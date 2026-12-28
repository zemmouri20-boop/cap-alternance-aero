<?php
// Compte apprenant de Cap Alternance Aéro (« Mon compte » dans index.html).
// Le mot de passe n'arrive jamais ici et le dossier arrive chiffré. L'adresse e-mail sert à envoyer un code, puis n'est pas gardée :
// la base n'en contient qu'une empreinte. La clé du dossier est gardée, chiffrée avec le secret du serveur, pour « Mot de passe oublié » :
// une copie de la base seule est illisible, mais l'éditeur, qui a aussi le secret, pourrait techniquement ouvrir un dossier.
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

// Réglages hors du dossier publié : dsn, user, pass, de (adresse d'envoi du domaine), secret (au moins 32 caractères au hasard)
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
function session(string $id,int $reprise=0): string {global $q,$t;$j=bin2hex(random_bytes(32));sql('DELETE FROM sessions WHERE fin<?',[$t]);
  sql('INSERT INTO sessions(jeton,compte,fin,reprise) VALUES(?,?,?,?)',[hash('sha256',$j),$id,$t+($reprise?900:(($q['long']??false)===true?SESSION_LONGUE:SESSION_COURTE)),$reprise]);return $j;}
function compteDe(): array {global $t;$j=hash('sha256',champ('jeton',HEX));
  $l=sql('SELECT c.*,s.reprise FROM sessions s JOIN comptes c ON c.id=s.compte WHERE s.jeton=? AND s.fin>=?',[$j,$t])->fetch();
  if(!$l)rend(401,['erreur'=>'session']);return $l;}
function prouve(string $id): array {global $ip;$p=champ('preuve',HEX);$k='c:'.$id;
  if(trop($k,10)||trop('i:'.$ip,300))rend(429,['erreur'=>'attente']);
  $l=sql('SELECT * FROM comptes WHERE id=?',[$id])->fetch();
  $ok=password_verify($p,$l?$l['preuve']:'$2y$10$V9M899OYSnLoJBjqU0hSL.ZajYsT11BdTlTEtMqxYcsZoFgKhoqTC');
  if(!$l||!$ok){note($k,900);note('i:'.$ip,900);rend(403,['erreur'=>'acces']);}
  sql('DELETE FROM essais WHERE cle=?',[$k]);return $l;}
const PREFIXE='cap-alternance-aero/compte/';
function coffre(string $cle,string $id): string {global $c;$k=hash_hkdf('sha256',$c['secret'],32,'cle-dossier');$iv=random_bytes(12);$x=openssl_encrypt($cle,'aes-256-gcm',$k,OPENSSL_RAW_DATA,$iv,$tag,$id);if($x===false)throw new RuntimeException('coffre');return base64_encode($iv.$tag.$x);}
function decoffre(string $v,string $id): string {global $c;$k=hash_hkdf('sha256',$c['secret'],32,'cle-dossier');$b=base64_decode($v);$x=openssl_decrypt(substr($b,28),'aes-256-gcm',$k,OPENSSL_RAW_DATA,substr($b,0,12),substr($b,12,16),$id);if($x===false)throw new RuntimeException('coffre');return $x;}
function empreinte(string $code,string $id,string $but): string {global $c;return hash_hmac('sha256',$code.'|'.$but.'|'.$id,$c['secret']);}
function courrier(string $a,string $sujet,string $txt): void {global $c;
  if(isset($c['essai'])){file_put_contents($c['essai'],json_encode([$a,$sujet,$txt])."\n",FILE_APPEND);return;}
  if(!mail($a,mb_encode_mimeheader($sujet,'UTF-8'),$txt,['From'=>$c['de'],'Content-Type'=>'text/plain; charset=utf-8','Content-Transfer-Encoding'=>'8bit','Auto-Submitted'=>'auto-generated'],'-f'.$c['de']))throw new RuntimeException('courrier');}
// Un code sert une fois, 15 minutes, cinq essais
function codeBon(string $id,string $but): void {global $t;$k=champ('code','/^[0-9]{6}$/D');
  $l=sql('SELECT * FROM codes WHERE id=? AND but=? AND fin>=?',[$id,$but,$t])->fetch();
  if($l)sql('UPDATE codes SET essais=essais+1 WHERE id=? AND but=?',[$id,$but]);
  if(!$l||$l['essais']>=5||!hash_equals($l['h'],empreinte($k,$id,$but)))rend(403,['erreur'=>'code']);
  if(!sql('DELETE FROM codes WHERE id=? AND but=? AND h=?',[$id,$but,$l['h']])->rowCount())rend(403,['erreur'=>'code']);}
$H=fn(string $p)=>password_hash($p,PASSWORD_BCRYPT);

switch($q['action']??''){
case 'code':
  $but=champ('but','/^(creer|reprise)$/D');$a=$q['email']??null;
  if(!is_string($a)||strlen($a)>190||$a!==strtolower($a)||!filter_var($a,FILTER_VALIDATE_EMAIL))rend(400,['erreur'=>'email']);
  $id=hash('sha256',PREFIXE.$a);
  // Une salle partage une adresse IP ; le plafond total reste sous le quota d'envoi de l'hébergement (100 par heure)
  if(trop('m:'.$id,4)||trop('n:'.$ip,60)||trop('envois',90))rend(429,['erreur'=>'envois']);
  note('m:'.$id,3600);note('n:'.$ip,3600);
  $la=(bool)sql('SELECT 1 FROM comptes WHERE id=?',[$id])->fetch();
  // La réponse est la même que le compte existe ou non : seul le titulaire de l'adresse l'apprend
  if(($but==='creer')===$la){
    if($la){note('envois',3600);courrier($a,'Cap Alternance Aéro : tu as déjà un compte',"Bonjour,\n\nQuelqu'un, sans doute toi, a voulu créer un compte avec cette adresse. Tu en as déjà un : choisis « Me connecter », ou « Mot de passe oublié ».\n\nSi ce n'est pas toi, tu n'as rien à faire.\n");}
    rend(200,['ok'=>true]);}
  $k=str_pad((string)random_int(0,999999),6,'0',STR_PAD_LEFT);
  sql('DELETE FROM codes WHERE fin<? OR (id=? AND but=?)',[$t,$id,$but]);sql('INSERT INTO codes(id,but,h,fin,essais) VALUES(?,?,?,?,0)',[$id,$but,empreinte($k,$id,$but),$t+900]);
  note('envois',3600);
  courrier($a,'Cap Alternance Aéro : ton code',"Bonjour,\n\n".($but==='creer'?"Voici le code pour créer ton compte : ":"Voici le code pour changer ton mot de passe : ").$k."\n\nIl marche pendant 15 minutes. Ne le donne à personne.\nSi tu n'as rien demandé, ignore cet e-mail.\n");
  rend(200,['ok'=>true]);
case 'creer':
  $id=champ('id',HEX);$cle=base64_decode(champ('cle_d','~^[A-Za-z0-9+/]{43}=$~D'),true);
  $v=[$id,$H(champ('preuve',HEX)),boite('cle',200),coffre($cle,$id),boite('dossier',TAILLE_MAX),1,$t,$t];
  codeBon($id,'creer');if(sql('SELECT 1 FROM comptes WHERE id=?',[$id])->fetch())rend(403,['erreur'=>'code']);
  sql('INSERT INTO comptes(id,preuve,cle,cle_r,dossier,version,cree,vu) VALUES(?,?,?,?,?,?,?,?)',$v);
  // Ménage : comptes sans connexion depuis deux ans
  sql('DELETE FROM sessions WHERE compte IN (SELECT id FROM comptes WHERE vu<?)',[$t-INACTIF]);sql('DELETE FROM comptes WHERE vu<?',[$t-INACTIF]);
  rend(200,['jeton'=>session($id),'version'=>1]);
case 'ouvrir':
  $l=prouve(champ('id',HEX));sql('UPDATE comptes SET vu=? WHERE id=?',[$t,$l['id']]);
  rend(200,['jeton'=>session($l['id']),'cle'=>$l['cle'],'version'=>(int)$l['version'],'dossier'=>$l['dossier']]);
case 'reprise':
  // Code reçu par e-mail : nouvelle serrure posée par le navigateur au second appel, avec la session de reprise
  $id=champ('id',HEX);codeBon($id,'reprise');$l=sql('SELECT * FROM comptes WHERE id=?',[$id])->fetch();if(!$l)rend(403,['erreur'=>'code']);
  rend(200,['jeton'=>session($id,1),'cle_d'=>base64_encode(decoffre($l['cle_r'],$id)),'version'=>(int)$l['version'],'dossier'=>$l['dossier']]);
case 'lire':
  $l=compteDe();if((int)$l['reprise'])rend(401,['erreur'=>'session']);sql('UPDATE comptes SET vu=? WHERE id=?',[$t,$l['id']]);$v=(int)$l['version'];
  rend(200,['version'=>$v]+($v!==($q['version']??0)?['dossier'=>$l['dossier']]:[]));
case 'garder':
  $l=compteDe();if((int)$l['reprise'])rend(401,['erreur'=>'session']);$v=$q['version']??null;if(!is_int($v))rend(400,['erreur'=>'format']);
  // La version connue de l'appareil doit être la dernière : un vieil appareil n'écrase jamais un travail plus récent
  $n=sql('UPDATE comptes SET dossier=?,version=version+1,vu=? WHERE id=? AND version=?',[boite('dossier',TAILLE_MAX),$t,$l['id'],$v])->rowCount();
  if(!$n)rend(409,['erreur'=>'version']);
  rend(200,['version'=>$v+1]);
case 'changer':
  // Mot de passe actuel exigé en plus de la session, sauf dans les 15 minutes qui suivent un code reçu par e-mail
  $l=compteDe();if(!(int)$l['reprise'])prouve($l['id']);
  sql('UPDATE comptes SET preuve=?,cle=?,vu=? WHERE id=?',[$H(champ('n_preuve',HEX)),boite('cle',200),$t,$l['id']]);
  sql('DELETE FROM sessions WHERE compte=?',[$l['id']]);sql('DELETE FROM essais WHERE cle=?',['c:'.$l['id']]);
  rend(200,['jeton'=>session($l['id'])]);
case 'supprimer':
  $s=compteDe();$l=prouve($s['id']);
  sql('DELETE FROM sessions WHERE compte=?',[$l['id']]);sql('DELETE FROM comptes WHERE id=?',[$l['id']]);rend(200,['ok'=>true]);
case 'fermer':
  sql('DELETE FROM sessions WHERE jeton=?',[hash('sha256',champ('jeton',HEX))]);rend(200,['ok'=>true]);
default:rend(400,['erreur'=>'action']);
}
