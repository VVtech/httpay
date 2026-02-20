#!/usr/bin/env python3
"""
YouTube transcript fetcher using youtube_transcript_api.
Usage: python3 yt_transcript.py <video_id> [lang]
Returns JSON to stdout.
"""
import sys
import json

def main():
    if len(sys.argv) < 2:
        print(json.dumps({"error": "Missing video_id argument"}))
        sys.exit(1)

    video_id = sys.argv[1]
    lang = sys.argv[2] if len(sys.argv) > 2 else None

    try:
        from youtube_transcript_api import YouTubeTranscriptApi
        from youtube_transcript_api._errors import (
            TranscriptsDisabled,
            NoTranscriptFound,
            VideoUnavailable,
        )

        api = YouTubeTranscriptApi()

        # Try specified language, fall back to any available
        try:
            if lang:
                transcript = api.fetch(video_id, languages=[lang, 'en'])
            else:
                transcript = api.fetch(video_id)
        except Exception:
            # Fall back: list available transcripts and pick first
            try:
                transcript_list = api.list(video_id)
                # Try auto-generated English first
                try:
                    t = transcript_list.find_generated_transcript(['en'])
                    transcript = t.fetch()
                except Exception:
                    # Get first available
                    t = next(iter(transcript_list))
                    transcript = t.fetch()
            except Exception as e2:
                print(json.dumps({"error": str(e2), "videoId": video_id}))
                sys.exit(0)

        items = list(transcript)
        segments = [
            {
                "text": item.text,
                "start": round(item.start, 2),
                "duration": round(item.duration, 2)
            }
            for item in items
        ]

        full_text = " ".join(item.text for item in items)
        full_text = " ".join(full_text.split())  # normalize whitespace

        result = {
            "videoId": video_id,
            "segmentCount": len(segments),
            "fullText": full_text[:50000],
            "segments": segments[:500],
            "truncated": len(full_text) > 50000 or len(segments) > 500,
        }
        print(json.dumps(result))

    except ImportError:
        print(json.dumps({"error": "youtube_transcript_api not installed", "videoId": video_id}))
        sys.exit(1)
    except Exception as e:
        print(json.dumps({"error": str(e), "videoId": video_id}))
        sys.exit(0)

if __name__ == "__main__":
    main()
