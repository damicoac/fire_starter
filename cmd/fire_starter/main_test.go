		{":8765", "0.0.0.0"},     // wildcard: must NOT look loopback
		{"0.0.0.0:9", "0.0.0.0"}, // explicit wildcard
		{"[::]:9", "::"},         // IPv6 wildcard