// The only source of the vendored editor bundle: exactly these TipTap modules, exposed as one
// global (window.NotifyEditorKit) for public/js/notify-editor.js. No application code here.
import { Editor, Extension, mergeAttributes } from '@tiptap/core';
import StarterKit from '@tiptap/starter-kit';
import Highlight from '@tiptap/extension-highlight';
import Image from '@tiptap/extension-image';
import Subscript from '@tiptap/extension-subscript';
import Superscript from '@tiptap/extension-superscript';

window.NotifyEditorKit = Object.freeze({ version: '3.31.4', Editor, Extension, mergeAttributes, StarterKit, Highlight, Image, Subscript, Superscript });
