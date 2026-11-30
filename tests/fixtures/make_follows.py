"""Builds tests/fixtures/follows/: follower lists in the shapes Instagram, TikTok and X export them.
Every account name is fictional. Run: python3 tests/fixtures/make_follows.py"""
import json, os
HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'follows')
T = 1788000000          # 2026-08-29 (seconds, as Instagram writes it)
def ig_list(names, t0):
    return [{"title": "", "media_list_data": [], "string_list_data": [{"href": f"https://www.instagram.com/{n}", "value": n, "timestamp": t0 + i * 3600}]} for i, n in enumerate(names)]
def ig_following(names, t0):     # newer exports: the name in "title", no "value"
    return {"relationships_following": [{"title": n, "string_list_data": [{"href": f"https://www.instagram.com/_u/{n}", "timestamp": t0 + i * 3600}]} for i, n in enumerate(names)]}
circle = ['harbour_mutual_1', 'harbour_mutual_2', 'dock_friend', 'port_varan_news']
anna = {'followers': circle + ['ben_harbour', 'anna_cousin', 'gym_buddy'], 'following': circle + ['ben_harbour', 'travel_daily']}
ben = {'followers': circle + ['anna_harbour', 'ben_old_team'], 'following': circle + ['anna_harbour', 'crypto_tips']}
os.makedirs(HERE, exist_ok=True)
for who, L in (('anna', anna), ('ben', ben)):
    d = os.path.join(HERE, 'ig-' + who); os.makedirs(d, exist_ok=True)
    t0 = T if who == 'anna' else T - 200 * 86400      # friends of both followed them at different times
    fol = ig_list(L['followers'], t0)
    fol.append({"title": "", "media_list_data": [], "string_list_data": [{"href": "https://www.instagram.com/watcher_77", "value": "watcher_77", "timestamp": T + 30 * 86400 + (0 if who == 'anna' else 3 * 3600)}]})
    json.dump(fol, open(os.path.join(d, 'followers_1.json'), 'w'), indent=1)
    json.dump(ig_following(L['following'], t0), open(os.path.join(d, 'following.json'), 'w'), indent=1)
json.dump({"Profile": {"Profile Information": {"ProfileMap": {"userName": "carl_tk"}}},
           "Activity": {"Follower List": {"FansList": [{"Date": "2026-08-01 10:00:00", "UserName": "fan_one"}, {"Date": "2026-08-02 11:00:00", "UserName": "fan_two"}]},
                        "Following List": {"Following": [{"Date": "2026-08-03 12:00:00", "UserName": "fan_one"}]}}},
          open(os.path.join(HERE, 'tiktok-user_data.json'), 'w'), indent=1)
open(os.path.join(HERE, 'x-follower.js'), 'w').write('window.YTD.follower.part0 = ' + json.dumps([{"follower": {"accountId": "1001", "userLink": "https://twitter.com/intent/user?user_id=1001"}}, {"follower": {"accountId": "1002", "userLink": "https://twitter.com/intent/user?user_id=1002"}}], indent=1))
open(os.path.join(HERE, 'x-following.js'), 'w').write('window.YTD.following.part0 = ' + json.dumps([{"following": {"accountId": "1001", "userLink": "https://twitter.com/intent/user?user_id=1001"}}], indent=1))
open(os.path.join(HERE, 'x-account.js'), 'w').write('window.YTD.account.part0 = ' + json.dumps([{"account": {"username": "dana_x", "accountId": "999"}}], indent=1))
print('wrote', sorted(os.listdir(HERE)))
