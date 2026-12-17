#!/usr/bin/perl
###############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007  Michael Tremer & Christian Schmidt                      #
#                                                                             #
# This program is free software: you can redistribute it and/or modify        #
# it under the terms of the GNU General Public License as published by        #
# the Free Software Foundation, either version 3 of the License, or           #
# (at your option) any later version.                                         #
#                                                                             #
# This program is distributed in the hope that it will be useful,             #
# but WITHOUT ANY WARRANTY; without even the implied warranty of              #
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the               #
# GNU General Public License for more details.                                #
#                                                                             #
# You should have received a copy of the GNU General Public License           #
# along with this program.  If not, see <http://www.gnu.org/licenses/>.       #
#                                                                             #
###############################################################################
#
#
# This file is AddOn of the IPFire Firewall base on IPCop-Addon IPTraffic
#
# $Id: iptraffic.cgi, v0.8.5-beta 2026-12-17 RadioCarbon <frank@cybermainzel.de>$
#

# enable only the following on debugging purpose
use warnings;
use strict;
# needs Perl-DBI-Addon
use DBI;
use Carp ();
use CGI::Carp 'fatalsToBrowser';
use Socket;
use Fatal qw/ open /;
use RRDs;

require '/var/ipfire/general-functions.pl';
require "${General::swroot}/lang.pl";
require "${General::swroot}/header.pl";

my $version = 'v0.8.5-beta';

my @line;
my @iptclients;
my @get_param;
my @devs_net;
my ( %ips, %arpcache, %iptsettings, %netsettings, %mainsettings, %color ) = ();

my $idarp = 0;
my $enabled_count = 0;
my $IPTrafficTable = "IPTraffic";

my $imgsys		= "/images";
my $imgstatic	= "$imgsys/iptraffic";
my $rrddir		= "/var/log/rrd/iptraffic";
my $iptrafficdb	= "/var/log/iptraffic/iptraffic.db";

## some iptraffic settings
$iptsettings{'ACTION'} = '';
$iptsettings{'SORT'} = '';
$iptsettings{'PARAM'} = '';
$iptsettings{'CLIENTNAME'} = '';

my $contents = $ENV{'QUERY_STRING'};
my @query =  split(/\?/,$ENV{'QUERY_STRING'});
$query[0] = '' unless defined $query[0]; # action-string
$query[1] = '' unless defined $query[1]; # hostid
$query[2] = '' unless defined $query[2]; # hostname
$query[3] = '' unless defined $query[3]; # period

&Header::getcgihash(\%iptsettings);
&General::readhash('/var/ipfire/ethernet/settings', \%netsettings);
&General::readhash('/var/ipfire/main/settings', \%mainsettings);

# IPTraffic: eigener Sprachblock
{
    package Lang;
    our %tr;

    my $de = ($mainsettings{'LANGUAGE'} // '') =~ /^de(?:$|[_.-])/i ? 1 : 0;
    my $language = $de ? 'de' : 'en';
    my $file = "/var/ipfire/addon-lang/iptraffic.$language.pl";
    do $file or warn "Cannot load $file: " . ($@ || $! || 'empty result') . "\n";

    my %labels = (
        'action' => ['Action', 'Aktion'],
        'all' => ['All', 'Alles'],
        'average' => ['Average', 'Durchschnitt'],
        'back' => ['Back', 'Zurück'],
        'bytes per second' => ['Bytes per second', 'Bytes pro Sekunde'],
        'caption' => ['Legend', 'Legende'],
        'current' => ['Current', 'Aktuell'],
        'day' => ['Day', 'Tag'],
        'graph per' => ['Graph per', 'Diagramm pro'],
        'hostname' => ['Hostname', 'Hostname'],
        'hour' => ['Hour', 'Stunde'],
        'incoming traffic in bytes per second' => ['Incoming traffic', 'Eingehender Verkehr'],
        'ip address' => ['IP Address', 'IP-Adresse'],
        'maximal' => ['Maximum', 'Maximum'],
        'minimal' => ['Minimum', 'Minimum'],
        'month' => ['Month', 'Monat'],
        'network' => ['Network', 'Netzwerk'],
        'outgoing traffic in bytes per second' => ['Outgoing traffic', 'Ausgehender Verkehr'],
        'remove' => ['Remove', 'Entfernen'],
        'week' => ['Week', 'Woche'],
        'year' => ['Year', 'Jahr'],
    );

    for my $key (keys %labels) {
        $tr{$key} = $labels{$key}->[$de] unless length($tr{$key} // '');
    }
    unless ($de) {
        @tr{qw(IPTraffic_load IPTraffic_send)} = ('Received', 'Transmitted');
    }
}

&General::readhash('/srv/web/ipfire/html/themes/'.$mainsettings{'THEME'}.'/include/colors.txt', \%color);

# check of clientparam
if (defined $iptsettings{'PARAM'}){
	my $client = $iptsettings{'PARAM'};

# add client to list
	if ($iptsettings{'ACTION'} eq 'add'){
		my $name = $iptsettings{'HOST'};
		setClientAction($client,'ADD',$name);
		siteReload();
	}
# delete client from list
	if ($iptsettings{'ACTION'} eq 'del'){
		setClientAction($client,'DEL');
		siteReload();
	}
# set trafficlimit on
	if ($iptsettings{'ACTION'} eq 'ON'){
		setClientAction($client,'ON');
#	siteReload();
	}
# set trafficlimit off
	if ($iptsettings{'ACTION'} eq 'OFF'){
		setClientAction($client,'OFF');
	#	siteReload();
	}
}
# set sort direction
if ($contents) {
	@get_param = split(/=/,$contents);
	$iptsettings{'SORT'} = $get_param[1];
}

### Call funktions, default List with Arplist
if ($iptsettings{'ACTION'} eq 'GRAPH'){
	&openWebUI();
	disp_singleclient();
	&closeWebUI();
}
### get image of traffic
elsif ($query[0] eq "graph"){
	iptrafficgraph($query[1],$query[2],$query[3]);
}
else{
	&openWebUI();
	disp_clientlist();
	disp_arp();
	&closeWebUI();
}

#########################################################
# subroutines

### open WebUI head + page + box
sub openWebUI{
	&Header::showhttpheaders();
	&Header::openpage($Lang::tr{'IPTraffic_title'}, 1, '');
	&Header::openbigbox('100%', 'left');
}

### close WebUI box + page
sub closeWebUI{
&Header::closebigbox();
&Header::closepage();
}

### reload self
sub siteReload{
	print "Status: 302 Found\n";
	print "Location: $ENV{'SCRIPT_NAME'}\n";
	print "URI: <$ENV{'SCRIPT_NAME'}>\n";
	print "Content-type: text/html\r\n\r\n";
}

### display single client graphs
sub disp_singleclient{

	my $client = $iptsettings{'PARAM'};
#	my %param =  split(/\;/,$ENV{'QUERY_STRING'});
#	my $client = $param{'client'};
	my $tmpHost = getHostnameFromTable($client);
	my $host = length($tmpHost) > 1 ? $tmpHost : $client ;
	my $back = "<a href='$ENV{'SCRIPT_NAME'}'>";

	&Header::openbox('100%', 'center', "$Lang::tr{'IPTraffic_graphs_stat'}");
	print "
	$back<img src='$imgsys/back.png' alt='$Lang::tr{'back'}' title='$Lang::tr{'back'}' /></a>
	<hr />";

	if ( -e "$rrddir/$client.rrd" ){
		my @ranges = qw(hour day week month year);
		my $base = $ENV{'SCRIPT_NAME'} . "?graph?$client?$host?";
		$base =~ s/([&<>"'])/sprintf("&#%d;", ord($1))/ge;
		print <<'STYLE';
<style>
#ipt-plots {text-align:center}
#ipt-plots input {position:absolute; opacity:0}
#ipt-plots label {display:inline-block; padding:4px 8px; cursor:pointer; font-weight:bold}
#ipt-plots input:focus-visible + label {outline:2px solid currentColor}
#ipt-plots input:checked + label {text-decoration:underline}
#ipt-plots img {display:none; margin:12px auto; max-width:100%; height:auto}
#ipt-all:checked ~ img {display:block}
STYLE
		for my $range (@ranges) {
			print "#ipt-$range:checked ~ img.ipt-$range {display:block}\n";
		}
		print "</style><div id='ipt-plots'>";
		for my $range (@ranges, 'all') {
			my $checked = $range eq 'day' ? ' checked' : '';
			print "<input type='radio' name='ipt-range' id='ipt-$range'$checked>"
			    . "<label for='ipt-$range'>$Lang::tr{$range}</label>";
		}
		for my $range (@ranges) {
			print "<img loading='lazy' class='ipt-$range' src='$base$range' alt='$Lang::tr{$range}'>";
		}
		print "</div>";
	}
	else{
		print "
	<div style='text-align:center'>$Lang::tr{'IPTraffic_graphs_stat'} $Lang::tr{'IPTraffic_not_found'}</div>
";
	}
	print "
	<hr />
	$back<img src='$imgsys/back.png' alt='$Lang::tr{'back'}' title='$Lang::tr{'back'}' /></a>
";
	&Header::closebox();
}

sub disp_clientlist{
	my ($sortarrowip, $sortarrowhn, $sortarrowou, $sortarrowouM, $sortarrowouW, $sortarrowouD, $sortarrowin, $sortarrowinM, $sortarrowinW, $sortarrowinD);
	$sortarrowip = $sortarrowhn = $sortarrowou = $sortarrowouM = $sortarrowouW = $sortarrowouD = $sortarrowin = $sortarrowinM = $sortarrowinW = $sortarrowinD =  '&nbsp;';
	my ($sum_incoming_all, $sum_incoming_month, $sum_incoming_week, $sum_incoming_day) = 0;
	my ($sum_outgoing_all, $sum_outgoing_month, $sum_outgoing_week, $sum_outgoing_day) = 0;
	my ($ipsort, $hnsort, $insort, $ousort, $insortM, $ousortM, $insortW, $ousortW, $insortD, $ousortD) = '';
	my ($i, $count) = 0;
	my @sorted_ip = '';
	my %traffic = getAllTrafficFromTable();
	my @ips = getIPfromTable();
	splice(@ips, $i, 1) if ($ips[$i] eq '');
	my $sort = defined $iptsettings{'SORT'} ? $iptsettings{'SORT'} : 'IPup';
	chomp $sort;
	if (length($sort) < 1){$sort = 'IPup';}

	$ipsort = 'IPdown';
	$hnsort = 'HNdown';
	$insort = 'INdown';
	$ousort = 'OUdown';
	$insortM = 'INdownM';
	$ousortM = 'OUdownM';
	$insortW = 'INdownW';
	$ousortW = 'OUdownW';
	$insortD = 'INdownD';
	$ousortD = 'OUdownD';

	SWITCH: {
		if ($sort eq 'IPup'){
			$sortarrowip .= '&#9650;';
			$ipsort = 'IPdown';
			@sorted_ip = map {sprintf "%d.%d.%d.%d", split /[,.]/} sort map {sprintf "%03d.%03d.%03d.%03d", split /[,.]/} @ips;
			last SWITCH;
		}
		if ($sort eq 'IPdown'){
			$sortarrowip .= '&#9660;';
			$ipsort = 'IPup';
			@sorted_ip = map {sprintf "%d.%d.%d.%d", split /[,.]/} reverse sort map {sprintf "%03d.%03d.%03d.%03d", split /[,.]/} @ips;
			last SWITCH;
		}
		if ($sort eq 'HNup'){
			$sortarrowhn .= '&#9650;';
			$hnsort = 'HNdown';
			@sorted_ip = map { $_->[1] } sort { lc($a->[0]) cmp lc($b->[0]) } map { [ $traffic{$_}{'hostname'}, $_ ] } keys %traffic;
			last SWITCH;
		}
		if ($sort eq 'HNdown'){
			$sortarrowhn .= '&#9660;';
			$hnsort = 'HNup';
			@sorted_ip = map { $_->[1] } sort { lc($b->[0]) cmp lc($a->[0]) } map { [ $traffic{$_}{'hostname'}, $_ ] } keys %traffic;
			last SWITCH;
		}
		if ($sort eq 'OUup'){
			$sortarrowou .= '&#9650;';
			$ousort = 'OUdown';
			@sorted_ip = map { $_->[1] } sort { $a->[0] <=> $b->[0] } map { [ $traffic{$_}{'alloutput'}, $_ ] } keys %traffic;
			last SWITCH;
		}
		if ($sort eq 'OUdown'){
			$sortarrowou .= '&#9660;';
			$ousort = 'OUup';
			@sorted_ip = map { $_->[1] } sort { $b->[0] <=> $a->[0] } map { [ $traffic{$_}{'alloutput'}, $_ ] } keys %traffic;
			last SWITCH;
		}
		if ($sort eq 'OUupM'){
			$sortarrowouM .= '&#9650;';
			$ousortM = 'OUdownM';
			@sorted_ip = map { $_->[1] } sort { $a->[0] <=> $b->[0] } map { [ $traffic{$_}{'monthoutput'}, $_ ] } keys %traffic;
			last SWITCH;
		}
		if ($sort eq 'OUdownM'){
			$sortarrowouM .= '&#9660;';
			$ousortM = 'OUupM';
			@sorted_ip = map { $_->[1] } sort { $b->[0] <=> $a->[0] } map { [ $traffic{$_}{'monthoutput'}, $_ ] } keys %traffic;
			last SWITCH;
		}
		if ($sort eq 'OUupW'){
			$sortarrowouW .= '&#9650;';
			$ousortW = 'OUdownW';
			@sorted_ip = map { $_->[1] } sort { $a->[0] <=> $b->[0] } map { [ $traffic{$_}{'weekoutput'}, $_ ] } keys %traffic;
			last SWITCH;
		}
		if ($sort eq 'OUdownW'){
			$sortarrowouW .= '&#9660;';
			$ousortW = 'OUupW';
			@sorted_ip = map { $_->[1] } sort { $b->[0] <=> $a->[0] } map { [ $traffic{$_}{'weekoutput'}, $_ ] } keys %traffic;
			last SWITCH;
		}
		if ($sort eq 'OUupD'){
			$sortarrowouD .= '&#9650;';
			$ousortD = 'OUdownD';
			@sorted_ip = map { $_->[1] } sort { $a->[0] <=> $b->[0] } map { [ $traffic{$_}{'dayoutput'}, $_ ] } keys %traffic;
			last SWITCH;
		}
		if ($sort eq 'OUdownD'){
			$sortarrowouD .= '&#9660;';
			$ousortD = 'OUupD';
			@sorted_ip = map { $_->[1] } sort { $b->[0] <=> $a->[0] } map { [ $traffic{$_}{'dayoutput'}, $_ ] } keys %traffic;
			last SWITCH;
		}
		if ($sort eq 'INup'){
			$sortarrowin .= '&#9650;';
			$insort = 'INdown';
			@sorted_ip = map { $_->[1] } sort { $a->[0] <=> $b->[0] } map { [ $traffic{$_}{'allinput'}, $_ ] } keys %traffic;
			last SWITCH;
		}
		if ($sort eq 'INdown'){
			$sortarrowin .= '&#9660;';
			$insort = 'INup';
			@sorted_ip = map { $_->[1] } sort { $b->[0] <=> $a->[0] } map { [ $traffic{$_}{'allinput'}, $_ ] } keys %traffic;
			last SWITCH;
		}
		if ($sort eq 'INupM'){
			$sortarrowinM .= '&#9650;';
			$insortM = 'INdownM';
			@sorted_ip = map { $_->[1] } sort { $a->[0] <=> $b->[0] } map { [ $traffic{$_}{'monthinput'}, $_ ] } keys %traffic;
			last SWITCH;
		}
		if ($sort eq 'INdownM'){
			$sortarrowinM .= '&#9660;';
			$insortM = 'INupM';
			@sorted_ip = map { $_->[1] } sort { $b->[0] <=> $a->[0] } map { [ $traffic{$_}{'monthinput'}, $_ ] } keys %traffic;
			last SWITCH;
		}
		if ($sort eq 'INupW'){
			$sortarrowinW .= '&#9650;';
			$insortW = 'INdownW';
			@sorted_ip = map { $_->[1] } sort { $a->[0] <=> $b->[0] } map { [ $traffic{$_}{'weekinput'}, $_ ] } keys %traffic;
			last SWITCH;
		}
		if ($sort eq 'INdownW'){
			$sortarrowinW .= '&#9660;';
			$insortW = 'INupW';
			@sorted_ip = map { $_->[1] } sort { $b->[0] <=> $a->[0] } map { [ $traffic{$_}{'weekinput'}, $_ ] } keys %traffic;
			last SWITCH;
		}
		if ($sort eq 'INupD'){
			$sortarrowinD .= '&#9650;';
			$insortD = 'INdownD';
			@sorted_ip = map { $_->[1] } sort { $a->[0] <=> $b->[0] } map { [ $traffic{$_}{'dayinput'}, $_ ] } keys %traffic;
			last SWITCH;
		}
		if ($sort eq 'INdownD'){
			$sortarrowinD .= '&#9660;';
			$insortD = 'INupD';
			@sorted_ip = map { $_->[1] } sort { $b->[0] <=> $a->[0] } map { [ $traffic{$_}{'dayinput'}, $_ ] } keys %traffic;
			last SWITCH;
		}
	}

	&Header::openbox('100%', 'left', "$Lang::tr{'IPTraffic_clientlist'}:");
	my $end = time;
#print "RRD-fetch Zeit: $end ";
	my $start = '-1h';

	print"
<style>
.table1colour {background-color: #d6d6d6;}
.table2colour {background-color: #f0f0f0;}
tr.table1colour:hover, tr.table2colour:hover { background: #a9a9a9; color: #fefefe;}
</style>
<table width='100%'>
	<tr bgcolor='#C0C0C0' style='heigt: 20px'>
		<td rowspan='2' width='30em' align='center'><b>#</b></td>
		<td rowspan='2' align='center'><b>$Lang::tr{'network'}</b></td>
		<td rowspan='2' width='110em' align='center'><b><a href='$ENV{'SCRIPT_NAME'}?SORT=$ipsort'>$Lang::tr{'ip address'}</a>".($sortarrowip eq '&nbsp;' ? '' : $sortarrowip)."</b></td>
		<td rowspan='2' width='110em' align='center'><b><a href='$ENV{'SCRIPT_NAME'}?SORT=$hnsort'>$Lang::tr{'hostname'}</a>".($sortarrowhn eq '&nbsp;' ? '' : $sortarrowhn)."</b></td>
		<td colspan='4' align='center'><b>$Lang::tr{'IPTraffic_load'}</b></td>
		<td colspan='4' align='center'><b>$Lang::tr{'IPTraffic_send'}</b></td>
		<td rowspan='2' colspan='3' align='center'><b>$Lang::tr{'action'}</b></td>
	</tr>
	<tr bgcolor='#C0C0C0'>
		<td align='center' style='width: 6em'><a href='$ENV{'SCRIPT_NAME'}?SORT=$insort'>$Lang::tr{'IPTraffic_sum'}</a>".($sortarrowin eq '&nbsp;' ? '' : $sortarrowin)."</td>
		<td align='center' style='width: 6em'><a href='$ENV{'SCRIPT_NAME'}?SORT=$insortM'>$Lang::tr{'IPTraffic_month'}</a>".($sortarrowinM eq '&nbsp;' ? '' : $sortarrowinM)."</td>
		<td align='center' style='width: 6em'><a href='$ENV{'SCRIPT_NAME'}?SORT=$insortW'>$Lang::tr{'IPTraffic_week'}</a>".($sortarrowinW eq '&nbsp;' ? '' : $sortarrowinW)."</td>
		<td align='center' style='width: 6em'><a href='$ENV{'SCRIPT_NAME'}?SORT=$insortD'>$Lang::tr{'IPTraffic_today'}</a>".($sortarrowinD eq '&nbsp;' ? '' : $sortarrowinD)."</td>
		<td align='center' style='width: 6em'><a href='$ENV{'SCRIPT_NAME'}?SORT=$ousort'>$Lang::tr{'IPTraffic_sum'}</a>".($sortarrowou eq '&nbsp;' ? '' : $sortarrowou)."</td>
		<td align='center' style='width: 6em'><a href='$ENV{'SCRIPT_NAME'}?SORT=$ousortM'>$Lang::tr{'IPTraffic_month'}</a>".($sortarrowouM eq '&nbsp;' ? '' : $sortarrowouM)."</td>
		<td align='center' style='width: 6em'><a href='$ENV{'SCRIPT_NAME'}?SORT=$ousortW'>$Lang::tr{'IPTraffic_week'}</a>".($sortarrowouW eq '&nbsp;' ? '' : $sortarrowouW)."</td>
		<td align='center' style='width: 6em'><a href='$ENV{'SCRIPT_NAME'}?SORT=$ousortD'>$Lang::tr{'IPTraffic_today'}</a>".($sortarrowouD eq '&nbsp;' ? '' : $sortarrowouD)."</td>
	</tr>";

	foreach my $ip (@sorted_ip){
		next if (!defined ($ip) || $ip eq '0.0.0.0');
		if (defined($traffic{$ip}{'limit'})){
			next if (trim($traffic{$ip}{'limit'}) eq 'DEL');
		}

		if ( !defined ( $traffic{$ip}{'allinput'})) { $traffic{$ip}{'allinput'} = 0;}
		if ( !defined ( $traffic{$ip}{'alloutput'})) { $traffic{$ip}{'alloutput'} = 0;}
		if ( !defined ( $traffic{$ip}{'monthinput'})) { $traffic{$ip}{'monthinput'} = 0;}
		if ( !defined ( $traffic{$ip}{'monthoutput'})) { $traffic{$ip}{'monthoutput'} = 0;}
		if ( !defined ( $traffic{$ip}{'weekinput'})) { $traffic{$ip}{'weekinput'} = 0;}
		if ( !defined ( $traffic{$ip}{'weekoutput'})) { $traffic{$ip}{'weekoutput'} = 0;}
		if ( !defined ( $traffic{$ip}{'dayinput'})) { $traffic{$ip}{'dayinput'} = 0;}
		if ( !defined ( $traffic{$ip}{'dayoutput'})) { $traffic{$ip}{'dayoutput'} = 0;}

		$sum_incoming_all += $traffic{$ip}{'allinput'};
		$sum_outgoing_all += $traffic{$ip}{'alloutput'};
		$sum_incoming_month += $traffic{$ip}{'monthinput'};
		$sum_outgoing_month += $traffic{$ip}{'monthoutput'};
		$sum_incoming_week += $traffic{$ip}{'weekinput'};
		$sum_outgoing_week += $traffic{$ip}{'weekoutput'};
		$sum_incoming_day += $traffic{$ip}{'dayinput'};
		$sum_outgoing_day += $traffic{$ip}{'dayoutput'};

		my $netColor = getNetworkColor($ip);
		my $hostname = defined ($traffic{$ip}{'hostname'}) ? $traffic{$ip}{'hostname'} : ' ';

		print "
	<tr class='table".($count++ % 2?1:2)."colour'>
		<td align='center'>".$count."</td>
		<td align='center'><img src='$imgstatic/$netColor.png' alt='$netColor' title='$netColor' /></td>
		<td align='center'>$ip</td>
		<td align='center'>$hostname</td>
		<td align='center'>".calcTraffic($traffic{$ip}{'allinput'})."</td>
		<td align='center'>".calcTraffic($traffic{$ip}{'monthinput'})."</td>
		<td align='center'>".calcTraffic($traffic{$ip}{'weekinput'})."</td>
		<td align='center'>".calcTraffic($traffic{$ip}{'dayinput'})."</td>
		<td align='center'>".calcTraffic($traffic{$ip}{'alloutput'})."</td>
		<td align='center'>".calcTraffic($traffic{$ip}{'monthoutput'})."</td>
		<td align='center'>".calcTraffic($traffic{$ip}{'weekoutput'})."</td>
		<td align='center'>".calcTraffic($traffic{$ip}{'dayoutput'})."</td>
		<td align='center' width='5%'>
			<form method='post' name='graph".$count."' action='$ENV{'SCRIPT_NAME'}'>
				<input type='hidden' name='ACTION' value='GRAPH' />
				<input type='hidden' name='PARAM' value='$ip' />
				<input type='image' name='$hostname' src='$imgstatic/graph.png' alt='$Lang::tr{'IPTraffic_graphs'}' title='$Lang::tr{'IPTraffic_graphs'}' />
			</form>
		</td>
		<td align='center' width='5%'>
			<form method='post' name='delete".$count."' action='$ENV{'SCRIPT_NAME'}'>
				<input type='hidden' name='ACTION' value='del' />
				<input type='hidden' name='PARAM' value='$ip' />
				<input type='image' name='$hostname' src='$imgsys/delete.gif' alt='$Lang::tr{'remove'}' title='$Lang::tr{'remove'}' onclick=\"return confirm('$Lang::tr{'IPTraffic_delete_item'}')\"/>
			</form>
		</td>
	</tr>
";
	}
	print "
	<tr bgcolor='#C0C0C0'>
		<td align='right' colspan='4' style='height: 2em'>$Lang::tr{'IPTraffic_sum'}</td>
		<td align='center'>".calcTraffic($sum_incoming_all)."</td>
		<td align='center'>".calcTraffic($sum_incoming_month)."</td>
		<td align='center'>".calcTraffic($sum_incoming_week)."</td>
		<td align='center'>".calcTraffic($sum_incoming_day)."</td>
		<td align='center'>".calcTraffic($sum_outgoing_all)."</td>
		<td align='center'>".calcTraffic($sum_outgoing_month)."</td>
		<td align='center'>".calcTraffic($sum_outgoing_week)."</td>
		<td align='center'>".calcTraffic($sum_outgoing_day)."</td>
		<td align='center' colspan='3'>&nbsp;</td>
	</tr>
</table>
";
	&Header::closebox();
}

## arp table entries
sub disp_arp{
	my $output = `/sbin/ip neigh list`;
	my @clientlist = getIPfromTable();
	my $count = 0;

	foreach my $line (split(/\n/, $output)){
		if ($line =~ m/^(.*) dev ([^ ]+) lladdr ([0-9a-f:]*) (.*)$/ || $line =~ m/^(.*) dev ([^ ]+)  (.*)$/){
			my $hostname = gethostbyaddr(inet_aton($1), AF_INET);
			$arpcache{$1} = $2.",".( $hostname ? $hostname : '' )."\n";
		}
	}

	&Header::openbox('100%', 'left', "$Lang::tr{'IPTraffic_add'}:");
	print"
<style>	.shownone { display: none; } </style>
<div>
<span style='float: left; background-color: #D6D6D6; padding: 0.8em;'><b>$Lang::tr{'IPTraffic_arp_table_entries'}</b></span>
<span style='float: right;'><button id='shownone'>$Lang::tr{'IPTraffic_view_table'}</button></span>
</div>
<div style='margin-top: 5em'>
<table width='100%' class='shownone' style='display: none;'>
	<tr style='background: #C0C0C0;'>
		<td width='15%' align='center' height='20'><b>$Lang::tr{'network'}</b></td>
		<td width='20%' align='center' height='20'><b>$Lang::tr{'ip address'}</b></td>
		<td width='65%' align='center' height='20'><b>$Lang::tr{'hostname'}</b></td>
		<td width='5%' align='center' height='20'><b>$Lang::tr{'action'}</b></td>
	</tr>
";
	foreach my $key (sort keys %arpcache){
		chomp ($key);
		@line = split (/\,/, $arpcache{$key});
		my $netname = (split(/-/,$line[0]))[0];
		chop $netname;
		next if ($netname eq 'red');
		chomp $line[1];
		print "
	<tr class='table".($count++ % 2?1:2)."colour' height='20'>
		<td align='center'><img src='$imgstatic/$netname.png' alt='$line[0]' title='$line[0]' /></td>
		<td align='center'>$key</td>
		<td align='center'>$line[1]</td>
		<td align='center'>";
		if (grep /^$key$/, @clientlist){
			print "
			<img src='$imgstatic/addfaint.gif' alt='$Lang::tr{'IPTraffic_no_add'}' title='$Lang::tr{'IPTraffic_no_add'}' />";
		}
		else{
			print "
			<form method='post' name='addfromlist".($idarp++)."' action='$ENV{'SCRIPT_NAME'}' enctype='multipart/form-data'>
			<input type='hidden' name='ACTION' value='add' />
			<input type='hidden' name='PARAM' value='$key' />
			<input type='hidden' name='CLIENTNAME' value='$line[1]' />
			<input type='image' name='$netname' src='$imgstatic/add$netname.gif' alt='$Lang::tr{'IPTraffic_add'}' title='$Lang::tr{'IPTraffic_add'}' />
			</form>";
		}
		print "
		</td>
	</tr>";
	}

	print "
</table>
</div>
<script>
var shownone = false;
document.querySelector(\"#shownone\").onclick = function () {
	if (shownone === false ) {
		document.querySelectorAll(\".shownone\")[0].style=\"display: block\";
		shownone = true;
		this.innerHTML = \"$Lang::tr{'IPTraffic_hide_table'}\";
	} else {
		document.querySelectorAll(\".shownone\")[0].style=\"display: none\";
		shownone = false;
		this.innerHTML = \"$Lang::tr{'IPTraffic_view_table'}\";
	}
}
</script>
";
	&Header::closebox();
}

sub calcTraffic{
	my $value = shift;
	$value = 0 unless defined $value; 
	my @unit = ('', 'K', 'M', 'G', 'T', 'P');
	my $i = 0;

	while ($value > 1000){
		$value = sprintf ( "%.1f", $value/1024);
		$i++;
	}
	return ($value < 0 ? "0" : $value+0 )."&nbsp;$unit[$i]B";
}

sub setClientAction{
	my $client = shift;
	my $action = shift;
	my $host = shift;

	my $sql = '';
	if ($action eq 'ADD'){
		if (defined $host){
			$sql = "INSERT INTO '".$IPTrafficTable."' (`client`, `hostname`, `date`) VALUES ( '".$client."', '".$host."', date('now'));";
		}
		else{
			$sql = "INSERT INTO '".$IPTrafficTable."' (`client`, `date`) VALUES ( '".$client."', date('now'));";
		}
	}

	if ($action eq 'DEL'){
		$sql = "UPDATE '".$IPTrafficTable."' SET `traflimit` = 'DEL' WHERE `client` = '".$client."';";
	}
	my $dbh = DBI->connect("dbi:SQLite:dbname=$iptrafficdb", "", "", {RaiseError => 1, AutoCommit=>1});
	my $Action= $dbh->prepare($sql);
	$Action->execute();
	$Action->finish();
}

### get network color
sub getNetworkColor{
	my $ipaddress = shift;
	my %devs_color = ('GREEN' => 'green', 'BLUE' => 'blue', 'ORANGE' => 'orange', 'RED' => 'red', 'GRAY' => 'gray');

	for my $color (keys %devs_color){
		if (exists($netsettings{$color."_DEV"})){
			next if ( $netsettings{$color."_DEV"} eq 'red0');

#			if ( &General::IpInSubnet($ipaddress, $netsettings{$color."_ADDRESS"}, $netsettings{$color."_NETMASK"})){
#				return substr($netsettings{$color."_DEV"}, 0, -1);
#			}
my $address = $netsettings{$color . "_ADDRESS"};
my $netmask = $netsettings{$color . "_NETMASK"};			if (Network::ip_address_in_network($ipaddress, "$address/$netmask")) {
                return substr($netsettings{$color . "_DEV"}, 0, -1);
            }
		}
	}
	return 'gray';
}

sub getHostnameFromTable{
	my $client = shift;
	my ($host, $sql);
	my $dbh = DBI->connect("dbi:SQLite:dbname=/var/log/iptraffic/iptraffic.db", "", "", {RaiseError => 1});
	$sql = "SELECT DISTINCT `hostname` FROM `".$IPTrafficTable."` WHERE `client` = '".$client."';";
	my $Statement = $dbh->prepare($sql);
	$Statement->execute;
	$Statement->bind_columns(\$host);
	$Statement->fetch();
	$Statement->finish();
	$dbh->disconnect() or warn $dbh->errstr;
	return $host;
}

sub getIPfromTable{
	my @clients = '';
	my ($client, $traflimit, $sql);
	my $dbh = DBI->connect("dbi:SQLite:dbname=/var/log/iptraffic/iptraffic.db", "", "", {RaiseError => 1});
	$sql = "SELECT DISTINCT `client`, `traflimit` FROM `".$IPTrafficTable."` WHERE `date` = date('now');";
	my $Statement = $dbh->prepare($sql);
	$Statement->execute;
	$Statement->bind_columns(\$client, \$traflimit);
	while($Statement->fetch()){
		$client = trim($client);
		if(length($client) > 0) {push(@clients, "$client");}
	}
	$Statement->finish();
	$dbh->disconnect() or warn $dbh->errstr;
	return @clients;
}

sub getAllTrafficFromTable{
	my %traffic;
	my @iplist = getIPfromTable();
	my ($client, $hostname, $date, $input, $output, $dayinput, $dayoutput, $weekinput, $weekoutput, $monthinput, $monthoutput, $traflimit, $port);

	my $dbh = DBI->connect("dbi:SQLite:dbname=/var/log/iptraffic/iptraffic.db", "", "", {RaiseError => 1});
	my $sql = '';
	my $Statement = $dbh->prepare($sql);
	foreach $client ( @iplist){
		$client = trim($client);
		if (length($client) > 0){
			$sql = "SELECT `hostname`, sum(`input`), sum(`output`), ";
			$sql.= "(SELECT sum(input) from '".$IPTrafficTable."' WHERE `client` = '".$client."' AND `date` = date('now')) as `dayinput`, ";
			$sql.= "(SELECT sum(output) from '".$IPTrafficTable."' WHERE `client` = '".$client."' AND `date` = date('now')) as `dayoutput`, ";
			$sql.= "(SELECT sum(input) from '".$IPTrafficTable."' WHERE `client` = '".$client."' AND `date` BETWEEN date('now', 'weekday 1', '-7 day') AND date('now')) as `weekinput`, ";
			$sql.= "(SELECT sum(output) from '".$IPTrafficTable."' WHERE `client` = '".$client."' AND `date` BETWEEN date('now', 'weekday 1', '-7 day') AND date('now')) as `weekoutput`, ";
			$sql.= "(SELECT sum(input) from '".$IPTrafficTable."' WHERE `client` = '".$client."' AND `date` BETWEEN date('now', 'start of month') AND date('now')) as `monthinput`, ";
			$sql.= "(SELECT sum(output) from '".$IPTrafficTable."' WHERE `client` = '".$client."' AND `date` BETWEEN date('now', 'start of month') AND date('now')) as `monthoutput`, ";
			$sql.= "`traflimit`, `port` from '".$IPTrafficTable."' WHERE `client` = '".$client."';";
			$Statement = $dbh->prepare($sql);
			$Statement->execute;
			$Statement->bind_columns(\$hostname, \$input, \$output, \$dayinput, \$dayoutput, \$weekinput, \$weekoutput, \$monthinput, \$monthoutput, \$traflimit, \$port);
			while($Statement->fetch()){
				$traffic{$client} = {'hostname' => $hostname, 'allinput' => $input, 'alloutput' => $output, 'dayinput' => $dayinput, 'dayoutput' => $dayoutput, 'weekinput' => $weekinput, 'weekoutput' => $weekoutput, 'monthinput' => $monthinput, 'monthoutput' => $monthoutput, 'limit' => $traflimit, 'port' => $port};
			}
		}
	}
	$Statement->finish();
	$dbh->disconnect() or warn $dbh->errstr;

	return %traffic;
}

sub iptrafficgraph{
	my $ip = $_[0];
	my $client   = $_[1];
	my $period = $_[2];
	chomp($client);

	print "Content-type: image/png\n\n";
	binmode(STDOUT);
	if (length($client) < 2) {$client = $ip;}
	my $comment = sprintf("%-40s%-20s%-30s%-25s%-25s\\j", $Lang::tr{'caption'}, $Lang::tr{'maximal'}, $Lang::tr{'average'}, $Lang::tr{'minimal'}, $Lang::tr{'current'});

	my $title  = "$client ($Lang::tr{$period})\n";

	my @rrd = ("-",
			"--start", "-1$period",	"-aPNG", "-i", "-z",
			"--title", "$title",
			"--border", "0",
			"--full-size-mode",
			"--slope-mode",
			"--pango-markup",
			"--interlaced",
			"--alt-y-grid", "-w 910", "-h 300",
			"-v ".$Lang::tr{'bytes per second'},
			"--font", "TITLE:0:sans mono bold oblique",
			"--color", "SHADEA".$color{"color19"},
			"--color", "SHADEB".$color{"color19"},
			"--color", "BACK".$color{"color21"},
			"-t $client $Lang::tr{'graph per'} $Lang::tr{$period}",
			"DEF:incoming=$rrddir/$ip.rrd:incoming:AVERAGE",
			"DEF:outgoing=$rrddir/$ip.rrd:outgoing:AVERAGE",
			"CDEF:incomingbits=incoming,8,*",
			"CDEF:outgoingbits=outgoing,8,*",
			"CDEF:outgoingnegbits=outgoing,-8,*",
			"HRULE:0#000000",
			"COMMENT:$comment",
			"AREA:incomingbits".$color{"color12"}.":".sprintf("%-20s",$Lang::tr{'incoming traffic in bytes per second'}),
			"GPRINT:incomingbits:MAX:%8.1lf %sBps",
			"GPRINT:incomingbits:AVERAGE:%8.1lf %sBps",
			"GPRINT:incomingbits:MIN:%8.1lf %sBps",
			"GPRINT:incomingbits:LAST:%8.1lf %sBps\\j",
			"AREA:outgoingnegbits".$color{"color13"}.":".sprintf("%-20s",$Lang::tr{'outgoing traffic in bytes per second'}),
			"GPRINT:outgoingbits:MAX:%8.1lf %sBps",
			"GPRINT:outgoingbits:AVERAGE:%8.1lf %sBps",
			"GPRINT:outgoingbits:MIN:%8.1lf %sBps",
			"GPRINT:outgoingbits:LAST:%8.1lf %sBps\\j",
			@{rrd_lastupdate()}
		);

	RRDs::graph (@rrd);

	my $error = RRDs::error;
	print "Error in RRD::graph for IPTraffic: $error\n" if $error;
}

sub rrd_lastupdate{
	my $result  = [];

	push @$result, "COMMENT:<span size='smaller'> </span>\\r";
	push @$result, "COMMENT:<span size='smaller' foreground='darkgray'>IPTraffic by IPFire.org</span>\\u";
	push @$result, "COMMENT:<span size='smaller' foreground='darkgray'>Last update\\: ". RRDescape(scalar localtime()) ."</span>\\r";

	return $result;
}
# This from munin-graph which is: Copyright (C) 2002-2004 Jimmy Olsen, Audun Ytterdal
# Munin has some pretty cool RRD graphing.
sub RRDescape{
	my $text = shift;
	return undef if not defined $text;
	$text =~ s/\\/\\\\/g;
	$text =~ s/:/\\:/g;
	return $text;
}
# hole die Daten aus der RRD
sub RRD_fetch{
	my($ip, $start, $end, $para) = @_;
	my ($incomming, $outgoing, $toggle) = (0, 0, 0);
	my ($dbstart, $step, $names, $data) = RRDs::fetch($rrddir.'/'.$ip.'.rrd', "--start=$start", "--end=$end", $para);
	my $ERROR = RRDs::error;
	print "Error in RRD::fetch for IP-Traffic: $ERROR\n" if $ERROR;

	foreach my $line (@$data) {
		foreach my $val (@$line) {
			$val = "N/A" unless defined $val;
			if ($toggle == 0)
			{
				$incomming += $val;
				$toggle = 1;
			}
			else
			{
				$outgoing += $val;
				$toggle = 0;
			}
		}
	}
	print "$incomming&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;$outgoing";
	print "<br>";
}

sub trim{
	my $str = shift;
	if (defined $str) {$str =~ s/^\s+|\s+$//g;}
	return $str;
}
################################################################################
