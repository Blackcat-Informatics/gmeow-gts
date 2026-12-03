"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CanonicalTerms,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #encoding }
GtsV2CanonicalTerms class >> frameOf: terms base: base [
	"The canonical terms frame (P3 2) of wire terms in dictionary order, as { 1. content. payload }. A wire term is { 1. text bytes }, { 2. lexical bytes. form. datatype id or nil. language or nil }, { 3. label }, { 4. subject. predicate. object }, { 5. digest. length. form. datatype id or nil. language or nil }, { 6. typed value record } or { 7. digest. length }; the form is 1 typed, 2 language, 3 ltr or 4 rtl."
	| runs blocks languages position |
	runs := OrderedCollection new.
	blocks := OrderedCollection new.
	languages := OrderedCollection new.
	position := 1.
	[ position <= terms size ] whileTrue: [
		| kind last run |
		kind := (terms at: position) first.
		last := position.
		[ last < terms size and: [ (terms at: last + 1) first = kind ] ] whileTrue: [ last := last + 1 ].
		run := terms copyFrom: position to: last.
		runs add: { kind. run size }.
		blocks add: (self blockOf: kind terms: run languages: languages).
		position := last + 1 ].
	^ { 1. { base. runs asArray. 1. 64 }. GtsCborWriter encode: { blocks asArray. languages asArray } }
]

{ #category : #encoding }
GtsV2CanonicalTerms class >> blockOf: kind terms: run languages: languages [
	kind = 1 ifTrue: [ ^ { 1 }, (self frontCode: (run collect: [ :term | term second ])) ].
	kind = 3 ifTrue: [ ^ { 3. (run collect: [ :term | term second ]) asArray } ].
	kind = 4 ifTrue: [
		^ { 4. (run collect: [ :term | term second ]) asArray. (run collect: [ :term | term third ]) asArray.
			(run collect: [ :term | term fourth ]) asArray } ].
	kind = 6 ifTrue: [ ^ { 6. (run collect: [ :term | term second ]) asArray } ].
	kind = 7 ifTrue: [
		^ { 7. (run collect: [ :term | term second ]) asArray. (run collect: [ :term | term third ]) asArray } ].
	^ { kind }, (kind = 2
		ifTrue: [ self frontCode: (run collect: [ :term | term second ]) ]
		ifFalse: [ { (run collect: [ :term | term second ]) asArray. (run collect: [ :term | term third ]) asArray } ]),
		(self formsOf: run offset: (kind = 2 ifTrue: [ 3 ] ifFalse: [ 4 ]) languages: languages)
]

{ #category : #encoding }
GtsV2CanonicalTerms class >> formsOf: run offset: offset languages: languages [
	"The forms, datatypes and language indexes of literal terms, the form being at the offset of the term."
	| forms datatypes indexes |
	forms := OrderedCollection new.
	datatypes := OrderedCollection new.
	indexes := OrderedCollection new.
	run do: [ :term |
		| form |
		form := term at: offset.
		forms add: form.
		form = 1
			ifTrue: [ datatypes add: (term at: offset + 1) ]
			ifFalse: [
				| tag |
				tag := term at: offset + 2.
				(languages includes: tag) ifFalse: [ languages add: tag ].
				indexes add: (languages indexOf: tag) - 1 ] ].
	^ { forms asArray. datatypes asArray. indexes asArray }
]

{ #category : #encoding }
GtsV2CanonicalTerms class >> frontCode: texts [
	"{ prefix lengths. suffix lengths. suffixes } with a restart every 64 terms."
	| prefixes lengths suffixes previous |
	prefixes := OrderedCollection new.
	lengths := OrderedCollection new.
	previous := #[].
	suffixes := ByteArray streamContents: [ :stream |
		texts doWithIndex: [ :text :index |
			| prefix limit |
			prefix := 0.
			(index - 1) \\ 64 = 0 ifFalse: [
				limit := previous size min: text size.
				[ prefix < limit and: [ (previous at: prefix + 1) = (text at: prefix + 1) ] ]
					whileTrue: [ prefix := prefix + 1 ] ].
			prefixes add: prefix.
			lengths add: text size - prefix.
			stream next: text size - prefix putAll: text startingAt: prefix + 1.
			previous := text ] ].
	^ { prefixes asArray. lengths asArray. suffixes }
]
