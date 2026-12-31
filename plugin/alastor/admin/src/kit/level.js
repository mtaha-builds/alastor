/* Copyright (C) 2026 Muhammad Taha. License: GPL-2.0-or-later */
import { createContext, useContext } from '@wordpress/element';

/** Level of the next heading at this place: 2 on a page, one more inside a titled section, panel or dialog. */
export const Level = createContext( 2 );
export const useLevel = () => Math.min( 6, useContext( Level ) );
