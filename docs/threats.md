# What can go wrong, and what stops it

A proxy server stands open to everyone who can reach its port. This list names the likely attacks, what rocks5
does about each, and the test that fails if it stops doing so. Tests are in `crates/*/src` and `crates/*/tests`.

## Someone who cannot log in

| Attack | What stops it | Test |
|---|---|---|
| Use a server that asks for no login | The program does not start without a login on a public address, unless `open_to_everyone` says so | `mistakes_are_found_and_explained` |
| Guess passwords | After 10 wrong logins a minute from one address, new logins from it are checked one after the other with growing pauses. The same happens to a name that many addresses guess at | `guessing_gets_slow_but_known_logins_pass`, `a_thousand_guesses_at_once_are_not_a_way_around`, `a_thousand_guesses_at_many_names_are_no_way_around_either` |
| Keep others out by guessing | Logins that worked before skip the queue. Who comes from an address that has no part in it does not notice. An address with many right logins may have more wrong ones | `guessing_passwords_is_slow_but_hurts_nobody_else`, `a_name_under_attack_stays_open_for_its_owners_neighbourhood`, `who_shares_an_address_with_many_others_is_not_slowed_down`, `guesses_from_one_address_do_not_keep_others_out` |
| Find out which names exist | An unknown name takes as long as a wrong password, also when many ask at once | `logins_by_password_and_by_token`, `the_time_does_not_tell_which_names_exist` |
| Read a stolen file with accounts | Chosen passwords are hashed with Argon2id; made-up ones are 120 random bits | `both_kinds` |
| Fill the server with silent connections | When it is full, the client that has kept it waiting longest has to go. Each message has 10 seconds in all, not per byte | `silent_clients_cannot_keep_others_out`, `silent_and_slow_clients_are_dropped` |
| Use up file handles | Fewer connections are accepted than the system has handles for. If they run out anyway, accepting pauses and logs one line | `a_full_server_closes_new_connections_at_once`, `trouble_leads_to_growing_pauses` |
| Crash it with odd bytes | No `unsafe` code in any crate; all parsers and whole sessions are fuzzed | `fuzz/` |
| Use someone's UDP session | Only the address that logged in may use it, and only one port of it at a time. The server's port is a random one of those it may use | `strangers_can_neither_use_nor_take_a_session`, `the_next_port_cannot_be_guessed` |

## Someone with an account

| Attack | What stops it | Test |
|---|---|---|
| Reach the server itself or its private network | Loopback, private, link-local and the server's own addresses are closed, also when written as a name, inside IPv6, or behind a DNS name. The address is checked after the lookup, and exactly that address is connected to | `the_server_itself_is_out_of_reach`, `public_addresses`, `closed_unless_opened` |
| Reach a cloud provider's internal service (169.254.169.254) | The same | `the_server_itself_is_out_of_reach` |
| Get around a rule by writing the address in another way | IPv4 inside IPv6 counts as what it is. A name opens only itself, not the address behind it | `an_ipv4_rule_holds_for_the_translated_address`, `a_name_opens_only_itself` |
| Send spam | Port 25 is closed | `closed_unless_opened` |
| Use more than the quota with many sessions at once | All sessions draw on one balance and set bytes aside before they move them | `a_balance_is_used_to_the_last_byte_by_many_sessions` |
| Get traffic that is not counted | Bytes are counted as they are handed over, by the same code that moves them. For UDP speed limits, empty packets count too | `what_clients_see_is_what_is_booked`, `everything_at_once`, `nobody_talks_for_free_on_the_tcp_connection` |
| Keep a session after the account has ended, or after its password was changed | Sessions belong to a login and end with it, also those that the old server still has after an upgrade | `an_end_date_and_a_ban_cut_running_sessions`, `a_new_login_ends_the_sessions_of_the_old_one`, `sessions_of_the_old_server_keep_to_the_limits` |
| Take all name lookups, or fill the memory with them | 32 at the same time for each account, and 32 addresses for each name | `one_account_cannot_take_all_name_lookups`, `a_name_with_thousands_of_addresses_keeps_a_few` |

## Someone who runs a website

| Attack | What stops it | Test |
|---|---|---|
| Get the proxy login or another site's cookies over plain HTTP | Browsers send requests to several sites over one connection to their proxy. Only the first one goes to its target, without the login; then the connection ends, and the browser opens another | `the_next_request_never_reaches_the_first_target` |
| Make two programs disagree where a request ends | The head is written anew from checked parts. A request whose end could be read in two ways is refused | `bodies_that_could_be_read_in_two_ways_are_refused`, `broken_bodies_are_refused`, `everybody_gets_what_is_theirs`, fuzz target `http` |
| Keep the server busy with answers that cost a lot of work | Heads have a limited number of lines, and after 100 answers of the kind "go on" nobody reads them any more | `one_website_cannot_stop_the_others`, `heads_cannot_be_made_to_cost_much` |
| Move a UDP conversation to another server through DNS | A name keeps its address for as long as it is in use | `a_conversation_stays_with_one_server` |

## Someone who has got hold of the server's user

| Attack | What stops it | Test |
|---|---|---|
| Wait for root to run a command, and lead it to other files | Commands do not follow links in the folder with the totals, and never open a file that someone has prepared. Settings that others than root can change may not lead root out of their folder | `links_lead_nowhere`, `root_is_not_led_elsewhere_by_others` |

## Accidents

| What happens | What stops damage | Test |
|---|---|---|
| The server crashes or loses power | Traffic is on disk every second, with checksums. A half-written line is ignored, and no line counts twice | `a_crash_at_any_byte_loses_at_most_the_last_line`, `a_crash_loses_two_seconds_at_most` |
| The disk is full or fails | Nothing is counted that was not written, and the same traffic is written again later | `a_full_disk_does_not_keep_the_server_down`, `a_line_that_could_not_be_taken_back_blocks_the_next_ones` |
| The ledger answers too late, or the answer is lost | Reports have numbers; the same one again is not counted again | `a_balance_is_used_to_the_last_byte_by_many_sessions` |
| A mistake in the settings, or a file that has moved | Nothing changes, and the message names the line | `serving_changing_and_stopping`, `a_file_that_is_gone_locks_nobody_out` |
| A new version does not start | The old one carries on | `a_new_version_that_does_not_start_changes_nothing` |
| Two upgrades at once | One of them wins, the other one ends | `two_upgrades_at_once_leave_one_server` |
| The server is stopped soon after an upgrade | The old one hears of it too | `a_stop_reaches_the_server_before_this_one_too` |
| The disk hangs while an account is removed | It is out within seconds, or as soon as the server can do anything again | `news_do_not_wait_for_the_disk`, `old_news_are_told_if_nobody_has_heard_them`, `a_ban_does_not_wait_for_a_ledger_that_hangs` |
| A transfer breaks off | Both sides get an error, not a normal end, so nobody takes half a file for a whole one. There is one exception, see below | `half_a_transfer_does_not_look_complete`, `a_download_that_was_cut_does_not_look_complete` |
| One session's data shows up in another | A kernel pipe that still holds data is closed, never used again | `both_directions_arrive_intact` |
| Secrets end up in the log | Logins have no readable debug form; error messages about accounts never repeat what is in the file | `the_log_has_no_passwords_and_no_targets`, `mistakes_are_explained_without_secrets` |

## What rocks5 does not protect against

- **Listeners on the way.** SOCKS5 sends names, passwords and data in clear text. Use it inside a tunnel you
  trust, or for traffic that is encrypted itself. TLS between client and server is planned.
- **The server's owner.** They can see who connects to where, if they choose to.
- **A flood that fills the network line.** That has to be stopped before it reaches the server.
- **Neighbours at the same address**, in two ways. Someone behind the same NAT who guesses the server's UDP port
  and sends a packet before the account's owner does can use that UDP session until the owner sends one. The same
  is possible after the owner's port has been silent for 5 seconds. And while someone there guesses passwords,
  a login that the server has not seen before can take up to 10 seconds, or has to be tried again.
- **A target that breaks off a download.** Many servers reset the connection after their last word, so a reset
  from the target reaches the client as a normal end. Formats that tell their length, and TLS, notice it.
