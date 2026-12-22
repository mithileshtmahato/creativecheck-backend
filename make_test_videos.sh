#!/bin/bash
# Creates the test videos used by test_backend.py in /tmp/vt (needs ffmpeg with libx264)
mkdir -p /tmp/vt && cd /tmp/vt
COL='-colorspace bt709 -color_primaries bt709 -color_trc bt709'
CBR='-c:v libx264 -preset ultrafast -b:v 50M -minrate 50M -maxrate 50M -bufsize 25M -x264-params nal-hrd=cbr:force-cfr=1 -pix_fmt yuv420p'
S='-f lavfi -i testsrc2=size=1920x1080:rate=25:duration=10'
ff(){ ffmpeg -v error -y "$@"; }
ff $S -vf noise=alls=30:allf=t $CBR $COL good.mp4
ff -f lavfi -i testsrc2=size=1280x720:rate=25:duration=10 -vf noise=alls=30:allf=t $CBR $COL wrong_dims.mp4
ff -f lavfi -i testsrc2=size=1920x1080:rate=30:duration=10 -vf noise=alls=30:allf=t $CBR $COL fps30.mp4
ff $S -vf noise=alls=30:allf=t -c:v libx264 -preset ultrafast -b:v 50M -pix_fmt yuv420p $COL abr.mp4
ff $S -vf noise=alls=30:allf=t $CBR nocolor.mp4
ff $S -vf noise=alls=30:allf=t $CBR -colorspace smpte170m -color_primaries smpte170m -color_trc smpte170m bt601.mp4
ff $S -vf noise=alls=30:allf=t $CBR $COL -f mov fake.mp4
ff $S -vf noise=alls=30:allf=t -c:v mpeg4 -b:v 50M -minrate 50M -maxrate 50M -bufsize 25M $COL mpeg4.mp4
dd if=/dev/urandom of=big.mp4 bs=1M count=201 status=none; head -c 5000 /dev/urandom > corrupt.mp4
