#!/usr/bin/perl
#
# This file is AddOn of the IPFire Firewall.
#
# IPFire is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# IPFire is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with IPFire.  If not, see <http://www.gnu.org/licenses/>.
#
# $Id: iptraffic.pl, v0.8.5-beta 2026-12-17 RadioCarbon $
#

use strict;
use DBI;
use RRDs;
use Socket;
use Fatal qw/ open /;

require '/var/ipfire/general-functions.pl';
require '/var/ipfire/lang.pl';

my $debug;
my $version		= 'v0.8.5-beta';
my $gruppe		= getgrnam("nobody");
my $user		= getpwnam("nobody");
my $FW 			= '/sbin/iptables';
my $iptrafficdb	= "/var/log/iptraffic/iptraffic.db";
my $IPTrafficTable = "IPTraffic";
my $rrddir		= "/var/log/rrd/iptraffic";
my ($Sekunden, $Minuten, $Stunden, $Monatstag, $Monat, $Jahr, $Wochentag, $Jahrestag, $Sommerzeit) = localtime(time);
my $heute = sprintf("%4d%02d%02d", $Jahr+1900, ++$Monat, $Monatstag);
($Sekunden, $Minuten, $Stunden, $Monatstag, $Monat, $Jahr, $Wochentag, $Jahrestag, $Sommerzeit) = localtime(time - 86400);
my $gestern = sprintf("%4d%02d%02d", $Jahr+1900, ++$Monat, $Monatstag);

foreach (@ARGV) {
	if ( $_ eq '-d' || $_ eq '--debug') {$debug = 1;}
	if ( $_ eq '-h' || $_ eq '--help' ) {print help(); exit 1;}
}

# read from iptables
my $a_output = `$FW -nvx -L CUSTOMOUTPUT`;
my $a_forward = `$FW -nvx -L CUSTOMFORWARD`;
my $a_input = `$FW -nvx -L CUSTOMINPUT`;

if ($debug == 1){print "Einträge in iptables:\n";}

# extract Traffic from iptables
my %output = extractTraffic($a_output);
my %forward = extractTraffic($a_forward);
my %input = extractTraffic($a_input);

if ($debug == 1){startdebug();}

# create/check Table in DB
my $dbh = DBI->connect("dbi:SQLite:dbname=$iptrafficdb", "", "", {RaiseError => 1});
my $sql = "CREATE TABLE IF NOT EXISTS '".$IPTrafficTable."'(client VARCHAR(16), hostname VARCHAR(25) default NULL, date INT UNSIGNED, input INT UNSIGNED, output INT UNSIGNED, traflimit INT UNSIGNED, port INT UNSIGNED);";
my $Statement = $dbh->prepare($sql);
$Statement->execute();
$Statement->finish();

my @iptclients = getIPTrafficClientlist();

foreach (sort @iptclients){
	chomp;
	my ($clientIP, $hostname, $tmpdate) = '';
	my ($date, $clientoutput, $clientinput, $traflimit, $clientinputsum, $clientoutputsum) = 0;
	my @buffer = ();
	my %dbTraffic;
	($clientIP, $hostname, $date, $clientinput, $clientoutput, $traflimit) =  split( /,/, $_ );

	if (trim($traflimit) eq 'DEL'){
		clientDelete($clientIP);
		if ($debug == 1){print "Client $clientIP deleted \n";}
		next;
	}

	($tmpdate = $date) =~ s/-//g;
	if ($tmpdate < $heute) {next;};

	# not Line in iptables: create item and set starttraffic = 0
	unless (exists($output{$clientIP})){ `$FW -A CUSTOMOUTPUT -d $clientIP -j RETURN`; $output{$clientIP}{'destination'} = 0;}
	unless (exists($forward{$clientIP})){
		`$FW -A CUSTOMFORWARD -d $clientIP -j RETURN`; $forward{$clientIP}{'destination'} = 0;
		`$FW -A CUSTOMFORWARD -s $clientIP -j RETURN`; $forward{$clientIP}{'source'} = 0;
	}
	unless (exists($input{$clientIP})) { `$FW -A CUSTOMINPUT -s $clientIP -j RETURN`; $input{$clientIP}{'source'} = 0;}

	$clientoutputsum = $input{$clientIP}{'source'} + $forward{$clientIP}{'source'};
	$clientinputsum = $output{$clientIP}{'destination'} + $forward{$clientIP}{'destination'};

	if ($debug == 1){
		printf ("%15s%15s%15s%15s%15s%15s%15s\n", $clientIP, $output{$clientIP}{'destination'}, $input{$clientIP}{'source'}, $forward{$clientIP}{'destination'}, $forward{$clientIP}{'source'}, $clientinputsum, $clientoutputsum);
	}
	unless ($clientoutputsum > $clientoutput){ $clientinputsum = 0;}
	updateTrafficCount($clientIP, $hostname, $clientinputsum, $clientoutputsum, $traflimit);
	updateiptrafficdata($clientIP, $clientinputsum, $clientoutputsum);
	
	if ($debug == 1){
		getClientTrafficfromDB($clientIP);
	}
}

$dbh->disconnect() or warn $dbh->errstr;

sub getIPTrafficClientlist{
	my $clientIP;
	my $hostname = '';
	my ($date, $output, $input, $traflimit, $port, $trafficReset) = 0;
	my $clientIPfirst = '';
	my @clientlist = '';

	my $sql = "SELECT * FROM '".$IPTrafficTable."' WHERE date = date('now') OR date = date('now', '-1 day') ORDER by date DESC;";
	$Statement = $dbh->prepare($sql);
	$Statement->bind_columns(\$clientIP, \$hostname, \$date, \$input, \$output, \$traflimit, \$port);
	$Statement->execute();
	while( $Statement->fetch()){
		my $sql = "SELECT COUNT(*) FROM `".$IPTrafficTable."` WHERE `client` = '".$clientIP."' AND `date` = date('now');";
		my $cStatement = $dbh->prepare($sql);
		$cStatement->execute;
		my $count = $cStatement->fetchrow;
		$cStatement->finish();

		unless ( $count > 0){
			$sql = "INSERT INTO '".$IPTrafficTable."' (`client`, `hostname`, `date`, `input`, `output`, `traflimit`) VALUES ( '".$clientIP."', '".$hostname."', date('now'), '".$input."', '".$output."', '".$traflimit."');";
			my $Insert= $dbh->prepare($sql);
			$Insert->execute();
			$Insert->finish();
			$trafficReset = 1;
		}
		push (@clientlist, "$clientIP, $hostname, $date, $input, $output, $traflimit \n");
	}
	$Statement->finish();

	# daily reset count traffic
	if ( $trafficReset == 1) {
		my $reset;
		$reset = `$FW -Z CUSTOMFORWARD`;
		$reset = `$FW -Z CUSTOMOUTPUT`;
		$reset = `$FW -Z CUSTOMINPUT`;
	}
	return @clientlist;
}

sub getNowIPTrafficFromTable{
	my $client = shift;
	my %traffic;
	my ($input, $output, $sql, $Statement);

	if (defined ($client)){
		$sql = "SELECT `input`, `output` from '".$IPTrafficTable."' WHERE `client` = '".$client."' AND `date` = date('now');";
		$Statement = $dbh->prepare($sql);
		$Statement->execute;
		$Statement->bind_columns(\$input, \$output);
		while($Statement->fetch()) {
				$traffic{ 'dayinput' } = $input;
				$traffic{ 'dayoutput' } = $output ;
		}
	}
	$Statement->finish();

	return %traffic;
}

sub updateTrafficCount{
	my $client = shift;
	my $hostname = shift;
	my $input = shift;
	my $output = shift;
	my $traflimit = shift;

	$hostname = (length($hostname) <= 2) ? gethostbyaddr(inet_aton($client), AF_INET) : $hostname;

	my $sql = "UPDATE '".$IPTrafficTable."' SET `client` = '".$client."', `hostname` = '".trim($hostname)."', `input` = '".$input."', `output` = '".$output."', `traflimit` = '".trim($traflimit)."' WHERE `client` = '".$client."' AND `date` = date('now');";
	my $Update = $dbh->prepare($sql);
	$Update->execute();
	$Update->finish();
}

sub updateiptrafficdata{
	my $ip = $_[0];
	my $incoming = int($_[1]/8);
	my $outgoing = int($_[2]/8);

	if ( !-e "$rrddir/$ip.rrd"){
		RRDs::create(
			"$rrddir/$ip.rrd",						"--step=60",
			"DS:incoming:DERIVE:600:0:125000000",	"DS:outgoing:DERIVE:600:0:125000000",
			"RRA:AVERAGE:0.5:1:576",				"RRA:AVERAGE:0.5:6:672",
			"RRA:AVERAGE:0.5:24:732",				"RRA:AVERAGE:0.5:144:1460"
		);
		chown($user, $gruppe, "$rrddir/$ip.rrd");
		my $ERROR = RRDs::error;
		print "Error in RRD::create for IP-Traffic: $ERROR\n" if $ERROR;
	}

	RRDs::update("$rrddir/$ip.rrd", "-t", "incoming:outgoing", "N:$incoming:$outgoing");

	my $error = RRDs::error;
	if ($error){ &General::log("iptraffic","$error");}
}

sub clientDelete{
	my $client = shift;
	my @ok = ();
	# remove client item from iptables
	$ok[0] = `$FW -D CUSTOMOUTPUT -d $client -j RETURN`;
	$ok[1] = `$FW -D CUSTOMINPUT -s $client -j RETURN`;
	$ok[2] = `$FW -D CUSTOMFORWARD -d $client -j RETURN`;
	$ok[3] = `$FW -D CUSTOMFORWARD -s $client -j RETURN`;

	# remove client rrd-file
	$ok[5] = unlink ("$rrddir/$client.rrd");

	# remove client from database
	my $sql = "DELETE FROM `".$IPTrafficTable."` WHERE `client` = '".$client."';";
	my $Delete = $dbh->prepare($sql);
	$Delete->execute();
	$Delete->finish();
}

sub extractTraffic{
	my $page = shift;
	my %clientHash;
	my @buffer;
	my @line = split('\n',$page);

	foreach (sort @line){
		chomp;
		@buffer = split(/\s+/, trim($_));
		if ($buffer[0] eq 'pkts' || $buffer[0] eq 'Chain') {next;};
		if ($debug == 1) {printf "0:%10s 1:%15s 2:%9s 3:%6s 4:%4s 5:%3s 6:%2s 7:%15s 8:%15s\n", $buffer[0], $buffer[1], $buffer[2], $buffer[3], $buffer[4], $buffer[5], $buffer[6], $buffer[7], $buffer[8];}
		if ($buffer[7] eq '0.0.0.0/0') {$clientHash{"$buffer[8]"}{'destination'} = $buffer[1];}
		if ($buffer[8] eq '0.0.0.0/0') {$clientHash{"$buffer[7]"}{'source'} = $buffer[1];}
	}
	return %clientHash;
}

sub trim{
	my $str = shift;
	$str =~ s/^\s+|\s+$//g;
	return $str;
}

sub startdebug{

printf "
Hole Traffic von iptables ...

%15s%15s%15s%15s%15s%15s%15s
----------------------------------------------------------------------------------------------------------
", "IP-Adresse", "IN", "OUT", "FWD IN", "FWD OUT", "Sum IN", "Sum OUT";
}

sub getClientTrafficfromDB{
	my $client = shift;
	my ($hostname, $input, $output);
	my $dbh = DBI->connect("dbi:SQLite:dbname=/var/log/iptraffic/iptraffic.db", "", "", {RaiseError => 1});
	my $sql = '';
	my $Select = $dbh->prepare($sql);
	$sql = "SELECT sum(`input`), sum(`output`) WHERE `client` = '".$client."'";
#	$Select = $dbh->prepare($sql);
#	$Select->execute;
#	$Select->bind_columns(\$input, \$output);
#	$Select->fetch();
	printf "0:%10s 1:%15s 2:%9s \n", $client, $input, $output;
}

sub help{
	return "
IPTraffic $version
Created 2014/2023 by Frank Mainz (RadioCarbon)
mail: ipfire\@cybermainzel.de

use option -d or --debug for debugging
use option -h or --help for help\n\n";
}
